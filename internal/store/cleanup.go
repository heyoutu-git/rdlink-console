package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// RetentionPolicy 描述各类留痕的保留策略（对齐 PRD §6.2 保留期与 §6.7 数据生命周期）。
//
// 合规要求：留痕类数据保留期**不得低于 180 天**，因此调用方必须传入合规下限。
type RetentionPolicy struct {
	// SessionDays / LoginDays / AuditDays 为按时间维度的保留天数。
	SessionDays int
	LoginDays   int
	AuditDays   int
	// MaxSessionRows / MaxLoginRows / MaxAuditRows 为按行数维度的上限。
	MaxSessionRows int
	MaxLoginRows   int
	MaxAuditRows   int
}

// CleanupStats 汇报一次清理的结果，便于日志与巡检。
type CleanupStats struct {
	SessionsDeleted   int64
	LoginsDeleted     int64
	AuditsDeleted     int64
	RevocationsPurged int64
	AttemptsPurged    int64
}

// Total 返回本次清理删除的行数合计。
func (c CleanupStats) Total() int64 {
	return c.SessionsDeleted + c.LoginsDeleted + c.AuditsDeleted + c.RevocationsPurged + c.AttemptsPurged
}

// Cleanup 按保留策略删除过期数据，并裁剪超出上限的旧记录。
//
// 建议由后台定时任务调用（间隔见 config.AuditConfig.CleanupInterval）。
// 全部删除语句都在同一事务内执行，避免清理中途失败留下不一致状态。
func (s *Store) Cleanup(ctx context.Context, p RetentionPolicy, now time.Time) (CleanupStats, error) {
	var stats CleanupStats
	if p.SessionDays <= 0 && p.LoginDays <= 0 && p.AuditDays <= 0 &&
		p.MaxSessionRows <= 0 && p.MaxLoginRows <= 0 && p.MaxAuditRows <= 0 {
		return stats, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stats, fmt.Errorf("store: 清理任务开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	nowMs := now.UnixMilli()

	// ---- 会话留痕：先按时间，再按行数 ----
	if p.SessionDays > 0 {
		cutoff := now.AddDate(0, 0, -p.SessionDays).UnixMilli()
		n, err := execCount(ctx, tx, `DELETE FROM session_record WHERE started_at < ?`, cutoff)
		if err != nil {
			return stats, fmt.Errorf("store: 按时间清理会话记录失败: %w", err)
		}
		stats.SessionsDeleted += n
	}
	if p.MaxSessionRows > 0 {
		n, err := execCount(ctx, tx,
			`DELETE FROM session_record WHERE started_at < (
			   SELECT started_at FROM session_record ORDER BY started_at DESC LIMIT 1 OFFSET ?
			 )`, p.MaxSessionRows)
		if err != nil {
			return stats, fmt.Errorf("store: 按行数裁剪会话记录失败: %w", err)
		}
		stats.SessionsDeleted += n
	}

	// ---- 登录留痕 ----
	if p.LoginDays > 0 {
		cutoff := now.AddDate(0, 0, -p.LoginDays).UnixMilli()
		n, err := execCount(ctx, tx, `DELETE FROM login_record WHERE ts < ?`, cutoff)
		if err != nil {
			return stats, fmt.Errorf("store: 按时间清理登录记录失败: %w", err)
		}
		stats.LoginsDeleted += n
	}
	if p.MaxLoginRows > 0 {
		n, err := execCount(ctx, tx,
			`DELETE FROM login_record WHERE ts < (
			   SELECT ts FROM login_record ORDER BY ts DESC LIMIT 1 OFFSET ?
			 )`, p.MaxLoginRows)
		if err != nil {
			return stats, fmt.Errorf("store: 按行数裁剪登录记录失败: %w", err)
		}
		stats.LoginsDeleted += n
	}

	// ---- 审计事件 ----
	if p.AuditDays > 0 {
		cutoff := now.AddDate(0, 0, -p.AuditDays).UnixMilli()
		n, err := execCount(ctx, tx, `DELETE FROM audit_event WHERE ts < ?`, cutoff)
		if err != nil {
			return stats, fmt.Errorf("store: 按时间清理审计事件失败: %w", err)
		}
		stats.AuditsDeleted += n
	}
	if p.MaxAuditRows > 0 {
		n, err := execCount(ctx, tx,
			`DELETE FROM audit_event WHERE ts < (
			   SELECT ts FROM audit_event ORDER BY ts DESC LIMIT 1 OFFSET ?
			 )`, p.MaxAuditRows)
		if err != nil {
			return stats, fmt.Errorf("store: 按行数裁剪审计事件失败: %w", err)
		}
		stats.AuditsDeleted += n
	}

	// ---- 已过期的令牌吊销标记（保留全量吊销标记，故用 expires_at 与 reason 双重过滤）----
	n, err := execCount(ctx, tx,
		`DELETE FROM token_denylist WHERE expires_at < ? AND reason <> 'account-wide'`, nowMs)
	if err != nil {
		return stats, fmt.Errorf("store: 清理过期令牌吊销标记失败: %w", err)
	}
	stats.RevocationsPurged = n

	// ---- 陈旧的登录失败计数（超过 30 天未活动）----
	n, err = execCount(ctx, tx,
		`DELETE FROM login_attempt WHERE updated_at < ?`, now.AddDate(0, 0, -30).UnixMilli())
	if err != nil {
		return stats, fmt.Errorf("store: 清理登录失败计数失败: %w", err)
	}
	stats.AttemptsPurged = n

	if err := tx.Commit(); err != nil {
		return stats, fmt.Errorf("store: 提交清理事务失败: %w", err)
	}
	return stats, nil
}

// execCount 在事务内执行一条删除语句并返回影响行数。
func execCount(ctx context.Context, tx *sql.Tx, query string, args ...any) (int64, error) {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
