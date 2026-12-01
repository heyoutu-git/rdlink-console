package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/heyoutu-git/rdlink-console/internal/model"
)

// UpsertSession 幂等写入一条会话留痕（FR-11-7）。
//
// 幂等键为 (session_id, direction)。第二次及以后的上报视为**补传或修正**：
//   - 可空字段（ended_at / duration_ms）仅在本次提供时覆盖，避免补传把已有值抹掉；
//   - 非空字段与字符串以本次为准，但空串不会覆盖旧值（部分上报场景）。
//
// 返回 created=true 表示新插入，false 表示命中已有记录并更新。
func (s *Store) UpsertSession(ctx context.Context, rec *model.SessionRecord, nowMs int64) (bool, error) {
	if rec == nil {
		return false, errors.New("store: 会话记录为空")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: 开启会话写事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	err = tx.QueryRowContext(ctx,
		`SELECT 1 FROM session_record WHERE session_id = ? AND direction = ?`,
		rec.SessionID, int(rec.Direction),
	).Scan(&exists)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		exists = 0
	case err != nil:
		return false, fmt.Errorf("store: 查询会话是否存在失败: %w", err)
	}

	const upsert = `
INSERT INTO session_record (
    session_id, direction, account_id, controller_id, controller_platform,
    controlled_id, controlled_platform, controlled_hostname, link_type,
    started_at, ended_at, duration_ms, result, fail_reason,
    local_ip_masked, remote_ip_masked, reporter_device_id, received_at, updated_at
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT (session_id, direction) DO UPDATE SET
    account_id          = COALESCE(excluded.account_id, session_record.account_id),
    controller_id       = CASE WHEN excluded.controller_id       = '' THEN session_record.controller_id       ELSE excluded.controller_id       END,
    controller_platform = CASE WHEN excluded.controller_platform = '' THEN session_record.controller_platform ELSE excluded.controller_platform END,
    controlled_id       = CASE WHEN excluded.controlled_id       = '' THEN session_record.controlled_id       ELSE excluded.controlled_id       END,
    controlled_platform = CASE WHEN excluded.controlled_platform = '' THEN session_record.controlled_platform ELSE excluded.controlled_platform END,
    controlled_hostname = CASE WHEN excluded.controlled_hostname = '' THEN session_record.controlled_hostname ELSE excluded.controlled_hostname END,
    link_type           = CASE WHEN excluded.link_type = 0 THEN session_record.link_type ELSE excluded.link_type END,
    started_at          = CASE WHEN excluded.started_at = 0 THEN session_record.started_at ELSE excluded.started_at END,
    ended_at            = COALESCE(excluded.ended_at, session_record.ended_at),
    duration_ms         = COALESCE(excluded.duration_ms, session_record.duration_ms),
    result              = excluded.result,
    fail_reason         = CASE WHEN excluded.fail_reason         = '' THEN session_record.fail_reason         ELSE excluded.fail_reason         END,
    local_ip_masked     = CASE WHEN excluded.local_ip_masked     = '' THEN session_record.local_ip_masked     ELSE excluded.local_ip_masked     END,
    remote_ip_masked    = CASE WHEN excluded.remote_ip_masked    = '' THEN session_record.remote_ip_masked    ELSE excluded.remote_ip_masked    END,
    reporter_device_id  = CASE WHEN excluded.reporter_device_id  = '' THEN session_record.reporter_device_id  ELSE excluded.reporter_device_id  END,
    received_at         = excluded.received_at,
    updated_at          = excluded.updated_at`

	if _, err := tx.ExecContext(ctx, upsert,
		rec.SessionID, int(rec.Direction), nullInt64(rec.AccountID), rec.ControllerID, rec.ControllerPlatform,
		rec.ControlledID, rec.ControlledPlatform, rec.ControlledHostname, int(rec.LinkType),
		rec.StartedAt, nullInt64(rec.EndedAt), nullInt64(rec.DurationMs), int(rec.Result), rec.FailReason,
		rec.LocalIPMasked, rec.RemoteIPMasked, rec.ReporterDeviceID, nowMs, nowMs,
	); err != nil {
		return false, fmt.Errorf("store: 写入会话记录失败: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: 提交会话记录失败: %w", err)
	}
	return exists == 0, nil
}

// sessionFilters 把查询条件编译为 WHERE 子句与参数列表。
//
// 全部使用占位符，杜绝拼接注入；返回的 where 已带 "WHERE" 前缀（无条件时为空串）。
func sessionFilters(q model.SessionQuery) (string, []any) {
	var conds []string
	var args []any

	if q.AccountID != nil {
		conds = append(conds, "account_id = ?")
		args = append(args, *q.AccountID)
	}
	if q.ControllerID != "" {
		conds = append(conds, "controller_id = ?")
		args = append(args, q.ControllerID)
	}
	if q.ControlledID != "" {
		conds = append(conds, "controlled_id = ?")
		args = append(args, q.ControlledID)
	}
	if q.SessionID != "" {
		conds = append(conds, "session_id = ?")
		args = append(args, q.SessionID)
	}
	if q.Direction != nil {
		conds = append(conds, "direction = ?")
		args = append(args, int(*q.Direction))
	}
	if q.Result != nil {
		conds = append(conds, "result = ?")
		args = append(args, int(*q.Result))
	}
	if q.LinkType != nil {
		conds = append(conds, "link_type = ?")
		args = append(args, int(*q.LinkType))
	}
	if q.FromMs != nil {
		conds = append(conds, "started_at >= ?")
		args = append(args, *q.FromMs)
	}
	if q.ToMs != nil {
		conds = append(conds, "started_at <= ?")
		args = append(args, *q.ToMs)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// CountSessions 返回满足条件的记录总数（用于分页）。
func (s *Store) CountSessions(ctx context.Context, q model.SessionQuery) (int64, error) {
	where, args := sessionFilters(q)
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM session_record`+where, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("store: 统计会话记录失败: %w", err)
	}
	return total, nil
}

// ListSessions 按条件检索会话记录，按开始时间倒序返回。
func (s *Store) ListSessions(ctx context.Context, q model.SessionQuery) ([]model.SessionRecord, error) {
	where, args := sessionFilters(q)
	limit, offset := normalizePage(q.Limit, q.Offset, maxQueryLimit)

	query := `SELECT session_id, direction, account_id, controller_id, controller_platform,
	                 controlled_id, controlled_platform, controlled_hostname, link_type,
	                 started_at, ended_at, duration_ms, result, fail_reason,
	                 local_ip_masked, remote_ip_masked, reporter_device_id, received_at, updated_at
	          FROM session_record` + where + ` ORDER BY started_at DESC, session_id ASC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 查询会话记录失败: %w", err)
	}
	defer rows.Close()

	out := make([]model.SessionRecord, 0, limit)
	for rows.Next() {
		rec, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历会话记录失败: %w", err)
	}
	return out, nil
}

// SessionStats 汇总满足条件的会话统计，供控制台概览使用。
func (s *Store) SessionStats(ctx context.Context, q model.SessionQuery) (model.SessionStats, error) {
	where, args := sessionFilters(q)
	// 注意：这里是变量拼接而非常量（where 为运行期生成），故用 := 而非 const。
	query := `
SELECT COUNT(1),
       COALESCE(SUM(CASE WHEN result = 0 THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN result = 1 THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN result = 2 THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN link_type = 1 THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN link_type = 2 THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(COALESCE(duration_ms, 0)), 0)
FROM session_record` + where

	var st model.SessionStats
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(
		&st.Total, &st.Success, &st.Failure, &st.Interrupted,
		&st.DirectCount, &st.RelayCount, &st.TotalDurMs,
	); err != nil {
		return model.SessionStats{}, fmt.Errorf("store: 汇总会话统计失败: %w", err)
	}
	return st, nil
}

// scanSession 把一行结果映射为领域对象。
func scanSession(rows *sql.Rows) (*model.SessionRecord, error) {
	var (
		rec      model.SessionRecord
		dir      int
		link     int
		res      int
		account  sql.NullInt64
		endedAt  sql.NullInt64
		duration sql.NullInt64
	)
	err := rows.Scan(
		&rec.SessionID, &dir, &account, &rec.ControllerID, &rec.ControllerPlatform,
		&rec.ControlledID, &rec.ControlledPlatform, &rec.ControlledHostname, &link,
		&rec.StartedAt, &endedAt, &duration, &res, &rec.FailReason,
		&rec.LocalIPMasked, &rec.RemoteIPMasked, &rec.ReporterDeviceID, &rec.ReceivedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("store: 解析会话记录失败: %w", err)
	}
	rec.Direction = model.Direction(dir)
	rec.LinkType = model.LinkType(link)
	rec.Result = model.SessionResult(res)
	rec.AccountID = fromNullInt64(account)
	rec.EndedAt = fromNullInt64(endedAt)
	rec.DurationMs = fromNullInt64(duration)
	return &rec, nil
}

// ---- 小工具 ----

// maxQueryLimit 是单次查询返回的行数上限，防止一次拉走整库。
const maxQueryLimit = 1000

// normalizePage 收敛分页参数：limit 落在 (0, max] 区间，offset 非负。
func normalizePage(limit, offset, max int) (int, int) {
	if limit <= 0 {
		limit = 100
	}
	if limit > max {
		limit = max
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// nullInt64 把可选指针转换为 sql.NullInt64。
func nullInt64(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

// fromNullInt64 把 sql.NullInt64 转换为可选指针。
func fromNullInt64(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	out := v.Int64
	return &out
}
