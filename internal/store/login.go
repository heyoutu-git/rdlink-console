package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/heyoutu-git/rdlink-console/internal/model"
)

// InsertLogin 幂等写入一条登录留痕。
//
// 幂等键为 idem_key（唯一索引 ux_login_idem）。重复上报直接命中唯一约束，
// 视为"已接收"，返回 created=false，客户端可安全出队（FR-11-7）。
func (s *Store) InsertLogin(ctx context.Context, rec *model.LoginRecord, nowMs int64) (bool, error) {
	if rec == nil {
		return false, errors.New("store: 登录记录为空")
	}
	const stmt = `
INSERT INTO login_record (
    idem_key, ts, account_id, account_name, action, method, result,
    fail_reason, api_server, device_id, my_id, source_ip_masked, received_at
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT (idem_key) DO NOTHING`

	res, err := s.db.ExecContext(ctx, stmt,
		rec.IdemKey, rec.Ts, nullInt64(rec.AccountID), rec.AccountName, string(rec.Action), rec.Method,
		int(rec.Result), rec.FailReason, rec.APIServer, rec.DeviceID, rec.MyID, rec.SourceIPMasked, nowMs,
	)
	if err != nil {
		return false, fmt.Errorf("store: 写入登录记录失败: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: 读取登录记录影响行数失败: %w", err)
	}
	return n > 0, nil
}

// loginFilters 编译登录记录查询条件。
func loginFilters(q model.LoginQuery) (string, []any) {
	var conds []string
	var args []any

	if q.AccountID != nil {
		conds = append(conds, "account_id = ?")
		args = append(args, *q.AccountID)
	}
	if q.DeviceID != "" {
		conds = append(conds, "device_id = ?")
		args = append(args, q.DeviceID)
	}
	if q.Action != "" {
		conds = append(conds, "action = ?")
		args = append(args, string(q.Action))
	}
	if q.Result != nil {
		conds = append(conds, "result = ?")
		args = append(args, int(*q.Result))
	}
	if q.FromMs != nil {
		conds = append(conds, "ts >= ?")
		args = append(args, *q.FromMs)
	}
	if q.ToMs != nil {
		conds = append(conds, "ts <= ?")
		args = append(args, *q.ToMs)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// CountLogins 返回满足条件的登录记录总数。
func (s *Store) CountLogins(ctx context.Context, q model.LoginQuery) (int64, error) {
	where, args := loginFilters(q)
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM login_record`+where, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("store: 统计登录记录失败: %w", err)
	}
	return total, nil
}

// ListLogins 按条件检索登录记录，按时间倒序返回。
func (s *Store) ListLogins(ctx context.Context, q model.LoginQuery) ([]model.LoginRecord, error) {
	where, args := loginFilters(q)
	limit, offset := normalizePage(q.Limit, q.Offset, maxQueryLimit)

	query := `SELECT id, idem_key, ts, account_id, account_name, action, method, result,
	                 fail_reason, api_server, device_id, my_id, source_ip_masked, received_at
	          FROM login_record` + where + ` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 查询登录记录失败: %w", err)
	}
	defer rows.Close()

	out := make([]model.LoginRecord, 0, limit)
	for rows.Next() {
		var (
			rec     model.LoginRecord
			account sql.NullInt64
			action  string
			result  int
		)
		if err := rows.Scan(
			&rec.ID, &rec.IdemKey, &rec.Ts, &account, &rec.AccountName, &action, &rec.Method,
			&result, &rec.FailReason, &rec.APIServer, &rec.DeviceID, &rec.MyID,
			&rec.SourceIPMasked, &rec.ReceivedAt,
		); err != nil {
			return nil, fmt.Errorf("store: 解析登录记录失败: %w", err)
		}
		rec.AccountID = fromNullInt64(account)
		rec.Action = model.LoginAction(action)
		rec.Result = model.SessionResult(result)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历登录记录失败: %w", err)
	}
	return out, nil
}
