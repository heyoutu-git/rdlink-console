// Package store 是持久化层，承载全部 SQL 与迁移逻辑。
//
// 选型说明：
//   - 驱动使用 modernc.org/sqlite（**纯 Go 实现**，无 CGO），
//     这样在 Windows 上无需安装 gcc，交叉编译到 Linux 也只需设置 GOOS/GOARCH；
//   - 上层只依赖本包导出的方法，不直接持有 *sql.DB，避免 SQL 泄漏到业务层；
//   - 表结构严格对齐 PRD §6.2，字段名与客户端 RDB 保持一致（R-14 防漂移）。
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	// 纯 Go SQLite 驱动，注册名为 "sqlite"。
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store 是持久化门面。
type Store struct {
	db  *sql.DB
	log *slog.Logger
}

// Options 是打开存储时的参数。
type Options struct {
	// DSN 是 SQLite 文件路径。
	DSN string
	// MaxOpenConns 限制连接数。
	MaxOpenConns int
	// BusyTimeout 是写锁等待时间。
	BusyTimeout time.Duration
	// Logger 用于记录迁移与清理日志。
	Logger *slog.Logger
}

// Open 打开数据库、初始化 PRAGMA 并执行迁移。
func Open(ctx context.Context, opts Options) (*Store, error) {
	if strings.TrimSpace(opts.DSN) == "" {
		return nil, errors.New("store: DSN 不能为空")
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}

	// SQLite 不会自动创建目录，这里兜底。
	if dir := filepath.Dir(opts.DSN); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("store: 创建数据目录 %s 失败: %w", dir, err)
		}
	}

	busyMs := opts.BusyTimeout.Milliseconds()
	if busyMs <= 0 {
		busyMs = 5000
	}
	dsn := fmt.Sprintf(
		"file:%s?_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)",
		opts.DSN, busyMs,
	)

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: 打开数据库失败: %w", err)
	}
	maxConns := opts.MaxOpenConns
	if maxConns <= 0 {
		maxConns = 4
	}
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)
	db.SetConnMaxLifetime(time.Hour)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: 连接数据库失败: %w", err)
	}

	s := &Store{db: db, log: log}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close 关闭底层连接池。
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB 暴露只读用途的句柄给同包的迁移与测试代码，业务层不应使用。
func (s *Store) DB() *sql.DB { return s.db }

// migrate 按文件名顺序应用 migrations/*.sql 中尚未执行的迁移。
//
// 每个迁移在独立事务内执行：成功则记录版本号，失败则整体回滚，
// 避免出现"表建了一半"的半成品 schema。
func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_version (
			version    INTEGER PRIMARY KEY,
			applied_at INTEGER NOT NULL
		)`); err != nil {
		return fmt.Errorf("store: 创建 schema_version 失败: %w", err)
	}

	applied, err := s.appliedVersions(ctx)
	if err != nil {
		return err
	}

	entries, err := fs.Glob(migrationsFS, "migrations/*.sql")
	if err != nil {
		return fmt.Errorf("store: 读取迁移清单失败: %w", err)
	}
	sort.Strings(entries)

	for _, path := range entries {
		version, name, err := parseMigrationName(path)
		if err != nil {
			return err
		}
		if applied[version] {
			continue
		}

		raw, err := migrationsFS.ReadFile(path)
		if err != nil {
			return fmt.Errorf("store: 读取迁移 %s 失败: %w", path, err)
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("store: 迁移 %s 开启事务失败: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, string(raw)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: 迁移 %s 执行失败: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_version(version, applied_at) VALUES(?, ?)`,
			version, time.Now().UnixMilli(),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: 迁移 %s 记录版本失败: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: 迁移 %s 提交失败: %w", name, err)
		}
		s.log.Info("已应用数据库迁移", "version", version, "name", name)
	}
	return nil
}

// appliedVersions 返回已应用的迁移版本集合。
func (s *Store) appliedVersions(ctx context.Context) (map[int]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM schema_version`)
	if err != nil {
		return nil, fmt.Errorf("store: 查询已应用迁移失败: %w", err)
	}
	defer rows.Close()

	out := make(map[int]bool)
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("store: 读取迁移版本失败: %w", err)
		}
		out[v] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历迁移版本失败: %w", err)
	}
	return out, nil
}

// parseMigrationName 从 migrations/0001_init.sql 解析出版本号与名称。
func parseMigrationName(path string) (int, string, error) {
	base := filepath.Base(path)
	name := strings.TrimSuffix(base, filepath.Ext(base))
	idx := strings.IndexByte(name, '_')
	if idx <= 0 {
		return 0, "", fmt.Errorf("store: 迁移文件名 %s 不符合 <版本号>_<名称>.sql 约定", base)
	}
	version, err := atoiStrict(name[:idx])
	if err != nil {
		return 0, "", fmt.Errorf("store: 迁移文件名 %s 的版本号非法: %w", base, err)
	}
	return version, name, nil
}

// atoiStrict 解析非负整数，拒绝空串与符号。
func atoiStrict(s string) (int, error) {
	if s == "" {
		return 0, errors.New("空版本号")
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("非数字字符 %q", c)
		}
		n = n*10 + int(c-'0')
		if n > 1_000_000 {
			return 0, errors.New("版本号过大")
		}
	}
	return n, nil
}
