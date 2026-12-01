package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/heyoutu-git/rdlink-console/internal/model"
)

// ErrNotFound 表示目标记录不存在。上层据此返回 404 而非 500。
var ErrNotFound = errors.New("store: 记录不存在")

// ErrConflict 表示唯一约束冲突（如用户名已存在）。
var ErrConflict = errors.New("store: 记录已存在")

// CreateAccount 新建账号。
//
// rec.PasswordHash 必须是 bcrypt 哈希，本层不做任何口令处理，
// 也**永不**记录或返回明文口令。
func (s *Store) CreateAccount(ctx context.Context, rec *model.Account, nowMs int64) (int64, error) {
	if rec == nil {
		return 0, errors.New("store: 账号为空")
	}
	const stmt = `
INSERT INTO account (username, display_name, password_hash, role, disabled, last_login_at, created_at, updated_at)
VALUES (?,?,?,?,?,?,?,?)`
	res, err := s.db.ExecContext(ctx, stmt,
		rec.Username, rec.DisplayName, rec.PasswordHash, defRole(rec.Role), boolToInt(rec.Disabled),
		rec.LastLoginAt, nowMs, nowMs,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return 0, fmt.Errorf("%w: 用户名 %s 已存在", ErrConflict, rec.Username)
		}
		return 0, fmt.Errorf("store: 创建账号失败: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: 读取新账号 ID 失败: %w", err)
	}
	return id, nil
}

// GetAccountByUsername 按用户名查询账号。
func (s *Store) GetAccountByUsername(ctx context.Context, username string) (*model.Account, error) {
	const query = `
SELECT id, username, display_name, password_hash, role, disabled, totp_secret, totp_enabled,
       last_login_at, created_at, updated_at
FROM account WHERE username = ?`
	return s.scanAccount(s.db.QueryRowContext(ctx, query, username))
}

// GetAccountByID 按 ID 查询账号。
func (s *Store) GetAccountByID(ctx context.Context, id int64) (*model.Account, error) {
	const query = `
SELECT id, username, display_name, password_hash, role, disabled, totp_secret, totp_enabled,
       last_login_at, created_at, updated_at
FROM account WHERE id = ?`
	return s.scanAccount(s.db.QueryRowContext(ctx, query, id))
}

// CountAccounts 返回账号总数；启动时用于判断是否需要创建初始管理员。
func (s *Store) CountAccounts(ctx context.Context) (int64, error) {
	var n int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM account`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: 统计账号失败: %w", err)
	}
	return n, nil
}

// TouchLastLogin 记录账号最近登录时间。
func (s *Store) TouchLastLogin(ctx context.Context, id, nowMs int64) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE account SET last_login_at = ?, updated_at = ? WHERE id = ?`, nowMs, nowMs, id,
	); err != nil {
		return fmt.Errorf("store: 更新最近登录时间失败: %w", err)
	}
	return nil
}

// UpdatePassword 更新账号口令哈希（口令修改后应吊销既有令牌）。
func (s *Store) UpdatePassword(ctx context.Context, id int64, hash string, nowMs int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE account SET password_hash = ?, updated_at = ? WHERE id = ?`, hash, nowMs, id,
	)
	if err != nil {
		return fmt.Errorf("store: 更新口令失败: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

// scanAccount 统一解析账号行，并把 sql.ErrNoRows 归一化为 ErrNotFound。
func (s *Store) scanAccount(row *sql.Row) (*model.Account, error) {
	var (
		rec         model.Account
		disabled    int
		totpEnabled int
	)
	err := row.Scan(&rec.ID, &rec.Username, &rec.DisplayName, &rec.PasswordHash,
		&rec.Role, &disabled, &rec.TOTPSecret, &totpEnabled,
		&rec.LastLoginAt, &rec.CreatedAt, &rec.UpdatedAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrNotFound
	case err != nil:
		return nil, fmt.Errorf("store: 查询账号失败: %w", err)
	}
	rec.Disabled = disabled != 0
	rec.TOTPEnabled = totpEnabled != 0
	return &rec, nil
}

// ---- 双重验证（FR-11-2FA）----

// SetTOTPSecret 保存 TOTP 密钥（绑定阶段，此时仍未启用）。
// secret 必须是规范化后的 Base32（由服务层负责）。
func (s *Store) SetTOTPSecret(ctx context.Context, id int64, secret string, nowMs int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE account SET totp_secret = ?, totp_enabled = 0, updated_at = ? WHERE id = ?`,
		secret, nowMs, id,
	)
	if err != nil {
		return fmt.Errorf("store: 保存 TOTP 密钥失败: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

// EnableTOTP 置位双重验证开关（验证码校验通过后调用）。
func (s *Store) EnableTOTP(ctx context.Context, id int64, nowMs int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE account SET totp_enabled = 1, updated_at = ? WHERE id = ?`, nowMs, id,
	)
	if err != nil {
		return fmt.Errorf("store: 开启双重验证失败: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

// ClearTOTP 关闭双重验证并清空密钥（下次开启走全新密钥）。
func (s *Store) ClearTOTP(ctx context.Context, id int64, nowMs int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE account SET totp_secret = '', totp_enabled = 0, updated_at = ? WHERE id = ?`,
		nowMs, id,
	)
	if err != nil {
		return fmt.Errorf("store: 关闭双重验证失败: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- 登录失败计数（R-12 防暴力破解）----

// LoginLockState 描述某用户名的失败计数与锁定状态。
type LoginLockState struct {
	FailCount   int
	LockedUntil int64
}

// Locked 报告在给定时刻是否处于锁定中。
func (s LoginLockState) Locked(nowMs int64) bool { return s.LockedUntil > nowMs }

// GetLoginState 读取失败计数；无记录时返回零值。
func (s *Store) GetLoginState(ctx context.Context, username string) (LoginLockState, error) {
	var st LoginLockState
	err := s.db.QueryRowContext(ctx,
		`SELECT fail_count, locked_until FROM login_attempt WHERE username = ?`, username,
	).Scan(&st.FailCount, &st.LockedUntil)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return LoginLockState{}, nil
	case err != nil:
		return LoginLockState{}, fmt.Errorf("store: 查询登录失败计数失败: %w", err)
	}
	return st, nil
}

// BumpLoginFailure 累加失败次数，达到阈值则写入锁定截止时间。
//
// maxFail <= 0 表示不启用锁定策略，此时仅清零。
func (s *Store) BumpLoginFailure(ctx context.Context, username string, maxFail int, lockForMs, nowMs int64) error {
	if maxFail <= 0 {
		return s.ResetLoginFailure(ctx, username, nowMs)
	}
	const stmt = `
INSERT INTO login_attempt (username, fail_count, locked_until, updated_at)
VALUES (?, 1, 0, ?)
ON CONFLICT (username) DO UPDATE SET
    fail_count   = login_attempt.fail_count + 1,
    updated_at   = excluded.updated_at,
    locked_until = CASE
        WHEN login_attempt.fail_count + 1 >= ? THEN ?
        ELSE login_attempt.locked_until
    END`
	if _, err := s.db.ExecContext(ctx, stmt, username, nowMs, maxFail, nowMs+lockForMs); err != nil {
		return fmt.Errorf("store: 累加登录失败次数失败: %w", err)
	}
	return nil
}

// ResetLoginFailure 清零失败计数与锁定（登录成功后调用）。
func (s *Store) ResetLoginFailure(ctx context.Context, username string, nowMs int64) error {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM login_attempt WHERE username = ?`, username,
	); err != nil {
		return fmt.Errorf("store: 清除登录失败计数失败: %w", err)
	}
	return nil
}

// ---- 小工具 ----

// defRole 规范化角色取值，非法值退化为 user。
func defRole(role string) string {
	if role == "admin" {
		return "admin"
	}
	return "user"
}

// boolToInt 把布尔值转为 SQLite 的 0/1。
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// isUniqueViolation 判断错误是否为唯一约束冲突。
//
// modernc.org/sqlite 的错误文本形如 "constraint failed: UNIQUE constraint failed: ..."，
// 这里用字符串匹配而非依赖具体错误类型，避免绑定到驱动内部类型。
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return containsFold(msg, "unique constraint") || containsFold(msg, "constraint failed")
}

// containsFold 是大小写不敏感的子串判断。
func containsFold(s, sub string) bool {
	return len(sub) == 0 || len(s) >= len(sub) && indexFold(s, sub) >= 0
}

// indexFold 返回大小写不敏感的子串起始位置，未命中返回 -1。
func indexFold(s, sub string) int {
	n, m := len(s), len(sub)
	if m == 0 {
		return 0
	}
	for i := 0; i+m <= n; i++ {
		if equalFold(s[i:i+m], sub) {
			return i
		}
	}
	return -1
}

// equalFold 比较两个等长字符串是否忽略大小写相等。
func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
