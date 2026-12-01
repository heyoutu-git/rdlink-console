package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/heyoutu-git/rdlink-console/internal/model"
)

// UpsertDevice 依据上报内容累积设备画像。
//
// 语义：
//   - 首次见到某 device_id 时插入，first_seen_at = now；
//   - 之后每次上报刷新 last_seen_at 与 record_count；
//   - 已知字段（my_id / platform / hostname）以本次非空值为准，
//     空值不覆盖旧值（部分上报不会把画像抹白）。
func (s *Store) UpsertDevice(ctx context.Context, dev *model.Device, nowMs int64) error {
	if dev == nil || dev.DeviceID == "" {
		return nil
	}
	const stmt = `
INSERT INTO device (device_id, my_id, platform, hostname, first_seen_at, last_seen_at, last_account, record_count)
VALUES (?,?,?,?,?,?,?,1)
ON CONFLICT (device_id) DO UPDATE SET
    my_id        = CASE WHEN excluded.my_id    = '' THEN device.my_id    ELSE excluded.my_id    END,
    platform     = CASE WHEN excluded.platform = '' THEN device.platform ELSE excluded.platform END,
    hostname     = CASE WHEN excluded.hostname = '' THEN device.hostname ELSE excluded.hostname END,
    last_seen_at = excluded.last_seen_at,
    last_account = COALESCE(excluded.last_account, device.last_account),
    record_count = device.record_count + 1`
	if _, err := s.db.ExecContext(ctx, stmt,
		dev.DeviceID, dev.MyID, dev.Platform, dev.Hostname, nowMs, nowMs, nullInt64(dev.LastAccount),
	); err != nil {
		return fmt.Errorf("store: 更新设备画像失败: %w", err)
	}
	return nil
}

// ListDevices 按最近活跃时间倒序返回设备列表。
func (s *Store) ListDevices(ctx context.Context, limit, offset int) ([]model.Device, int64, error) {
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM device`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: 统计设备失败: %w", err)
	}
	l, o := normalizePage(limit, offset, maxQueryLimit)

	rows, err := s.db.QueryContext(ctx,
		`SELECT device_id, my_id, platform, hostname, first_seen_at, last_seen_at, last_account, record_count
		 FROM device ORDER BY last_seen_at DESC LIMIT ? OFFSET ?`, l, o)
	if err != nil {
		return nil, 0, fmt.Errorf("store: 查询设备失败: %w", err)
	}
	defer rows.Close()

	out := make([]model.Device, 0, l)
	for rows.Next() {
		var (
			dev     model.Device
			account sql.NullInt64
		)
		if err := rows.Scan(&dev.DeviceID, &dev.MyID, &dev.Platform, &dev.Hostname,
			&dev.FirstSeenAt, &dev.LastSeenAt, &account, &dev.RecordCount); err != nil {
			return nil, 0, fmt.Errorf("store: 解析设备失败: %w", err)
		}
		dev.LastAccount = fromNullInt64(account)
		out = append(out, dev)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("store: 遍历设备失败: %w", err)
	}
	return out, total, nil
}

// AppendAuditEvent 写入一条服务端审计事件。
//
// detail 由调用方保证已脱敏；本层不做内容审查（避免在这里做隐式魔法）。
func (s *Store) AppendAuditEvent(ctx context.Context, ev *model.AuditEvent) error {
	if ev == nil {
		return nil
	}
	const stmt = `
INSERT INTO audit_event (ts, event, actor_id, subject, session_id, detail, source_ip)
VALUES (?,?,?,?,?,?,?)`
	if _, err := s.db.ExecContext(ctx, stmt,
		ev.Ts, ev.Event, nullInt64(ev.ActorID), ev.Subject, ev.SessionID, ev.Detail, ev.SourceIP,
	); err != nil {
		return fmt.Errorf("store: 写入审计事件失败: %w", err)
	}
	return nil
}

// ListAuditEvents 按时间倒序返回审计事件。
func (s *Store) ListAuditEvents(ctx context.Context, limit, offset int) ([]model.AuditEvent, error) {
	l, o := normalizePage(limit, offset, maxQueryLimit)
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, ts, event, actor_id, subject, session_id, detail, source_ip
		 FROM audit_event ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`, l, o)
	if err != nil {
		return nil, fmt.Errorf("store: 查询审计事件失败: %w", err)
	}
	defer rows.Close()

	out := make([]model.AuditEvent, 0, l)
	for rows.Next() {
		var (
			ev    model.AuditEvent
			actor sql.NullInt64
		)
		if err := rows.Scan(&ev.ID, &ev.Ts, &ev.Event, &actor, &ev.Subject,
			&ev.SessionID, &ev.Detail, &ev.SourceIP); err != nil {
			return nil, fmt.Errorf("store: 解析审计事件失败: %w", err)
		}
		ev.ActorID = fromNullInt64(actor)
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历审计事件失败: %w", err)
	}
	return out, nil
}

// RevokeToken 把令牌的 jti 加入吊销名单（FR-11-10：登出即失效）。
//
// 只记录标识与过期时间，**不存储令牌本身**；过期后由清理任务移除。
func (s *Store) RevokeToken(ctx context.Context, jti string, accountID int64, expiresAt, nowMs int64, reason string) error {
	if jti == "" {
		return fmt.Errorf("store: 吊销令牌时 jti 为空")
	}
	const stmt = `
INSERT INTO token_denylist (jti, account_id, revoked_at, expires_at, reason)
VALUES (?,?,?,?,?)
ON CONFLICT (jti) DO NOTHING`
	if _, err := s.db.ExecContext(ctx, stmt, jti, accountID, nowMs, expiresAt, reason); err != nil {
		return fmt.Errorf("store: 吊销令牌失败: %w", err)
	}
	return nil
}

// IsTokenRevoked 报告某 jti 是否已被吊销。
func (s *Store) IsTokenRevoked(ctx context.Context, jti string) (bool, error) {
	if jti == "" {
		return false, nil
	}
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM token_denylist WHERE jti = ?`, jti).Scan(&one)
	switch {
	case err == sql.ErrNoRows:
		return false, nil
	case err != nil:
		return false, fmt.Errorf("store: 查询令牌吊销状态失败: %w", err)
	}
	return true, nil
}

// RevokeAllForAccount 吊销某账号的全部在期令牌（改密/停用后调用）。
func (s *Store) RevokeAllForAccount(ctx context.Context, accountID int64, reason string, nowMs int64) (int64, error) {
	// 以账号维度记录一条"全量吊销起点"，签发校验时按 iat 比较即可失效旧令牌。
	const stmt = `
INSERT INTO token_denylist (jti, account_id, revoked_at, expires_at, reason)
VALUES (?,?,?,?,?)
ON CONFLICT (jti) DO UPDATE SET revoked_at = excluded.revoked_at`
	marker := fmt.Sprintf("account-all:%d", accountID)
	// expires_at 取一个足够远的未来（100 年后），由清理任务按"账号全量吊销"
	// 语义保留，避免误删导致短期内旧令牌重新可用。
	far := nowMs + 100*365*24*3600*1000
	if _, err := s.db.ExecContext(ctx, stmt, marker, accountID, nowMs, far, reason); err != nil {
		return 0, fmt.Errorf("store: 全量吊销令牌失败: %w", err)
	}
	return 1, nil
}

// AccountRevokedAfter 返回该账号最近一次全量吊销的时间戳；无记录返回 0。
//
// 签发校验逻辑：若令牌 iat <= 该时间戳，则视为已失效。
func (s *Store) AccountRevokedAfter(ctx context.Context, accountID int64) (int64, error) {
	marker := fmt.Sprintf("account-all:%d", accountID)
	var ts sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT revoked_at FROM token_denylist WHERE jti = ?`, marker).Scan(&ts)
	switch {
	case err == sql.ErrNoRows:
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("store: 查询账号全量吊销时间失败: %w", err)
	}
	if !ts.Valid {
		return 0, nil
	}
	return ts.Int64, nil
}
