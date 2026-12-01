// Package config 负责从环境变量加载运行配置。
//
// 设计约束（对齐 PRD §6.8 安全分级与 R-12）：
//   - 一律从环境变量读取，禁止把密钥、口令、服务器地址硬编码进源码或默认值；
//   - 缺失**必需**配置时直接启动失败（fail-fast），绝不退化为不安全的默认值；
//   - 敏感项（JWT secret、管理员初始口令）不设默认值、不打印、不落日志。
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config 是服务的全部运行期配置。
type Config struct {
	Server ServerConfig
	DB     DBConfig
	Auth   AuthConfig
	Audit  AuditConfig
	Log    LogConfig
}

// ServerConfig 控制 HTTP 监听与反向代理信任策略。
type ServerConfig struct {
	// Listen 是 HTTP 监听地址，例如 ":21114"。
	Listen string
	// ReadHeaderTimeout / ReadTimeout / WriteTimeout / IdleTimeout 为 http.Server 超时。
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	// ShutdownTimeout 是优雅关闭的最长等待时间。
	ShutdownTimeout time.Duration
	// TrustedProxyCIDRs 是允许提供 X-Forwarded-For / X-Real-IP 的代理网段。
	//
	// 为空表示**不信任任何代理**，此时一律使用 TCP 对端地址。
	// 这是刻意的安全默认值：rustdesk-api 因默认信任所有代理，
	// 导致伪造 X-Forwarded-For 即可绕过登录失败计数与 IP 封禁（见 PRD R-12）。
	TrustedProxyCIDRs []string
}

// DBConfig 描述持久化后端。
type DBConfig struct {
	// Driver 目前仅支持 "sqlite"。
	Driver string
	// DSN 是 SQLite 数据库文件路径。
	DSN string
	// MaxOpenConns 限制连接数；SQLite 建议 1~4，避免写锁竞争。
	MaxOpenConns int
	// BusyTimeout 是 SQLite 写锁等待时间。
	BusyTimeout time.Duration
}

// AuthConfig 描述账号、令牌与登录防护策略。
type AuthConfig struct {
	// JWTSecret 用于签发访问令牌。必填，长度下限 32 字节。
	JWTSecret []byte
	// TokenTTL 是访问令牌有效期（PRD FR-11-10：最短有效期）。
	TokenTTL time.Duration
	// Issuer 写入 JWT 的 iss 声明。
	Issuer string
	// BootstrapAdminUser / BootstrapAdminPassword 用于首次启动时创建初始管理员。
	//
	// 二者都为空则跳过创建（例如已有账号，或由运维另行创建）。
	// 该口令仅用于创建，不会回写任何文件；建议创建后立即修改。
	BootstrapAdminUser     string
	BootstrapAdminPassword string
	// AllowSelfRegister 控制客户端能否自助注册账号。
	// 默认 false（对齐 PRD §6.6「APP_REGISTER=false 关闭自助注册」）。
	AllowSelfRegister bool
	// LoginMaxFail 是触发临时锁定的连续失败次数，<=0 表示不锁定。
	LoginMaxFail int
	// LoginLockFor 是触发后的锁定时长。
	LoginLockFor time.Duration
	// BcryptCost 是口令哈希强度，默认 12。
	BcryptCost int
}

// AuditConfig 控制留痕数据的脱敏与保留策略。
type AuditConfig struct {
	// MaskIP 为 true 时，入库前对 IP 做打码（PRD FR-11-4 / §6.8）。
	MaskIP bool
	// SessionRetentionDays / LoginRetentionDays 为保留天数，下限 180（合规口径）。
	SessionRetentionDays int
	LoginRetentionDays   int
	// MaxSessionRows / MaxLoginRows 为行数上限，先到先清理。
	MaxSessionRows int
	MaxLoginRows   int
	// CleanupInterval 是后台清理任务的执行间隔。
	CleanupInterval time.Duration
}

// LogConfig 控制日志输出。
type LogConfig struct {
	// Level 取值 debug / info / warn / error。
	Level string
	// Format 取值 text / json。
	Format string
	// AddSource 是否输出调用位置。
	AddSource bool
}

// 关键默认值。注意：这里**没有任何密钥类默认值**。
const (
	defaultListen            = ":21114"
	defaultDBDriver          = "sqlite"
	defaultDBDSN             = "data/console.db"
	defaultBusyTimeout       = 5 * time.Second
	defaultMaxOpenConns      = 4
	defaultTokenTTL          = 12 * time.Hour
	defaultIssuer            = "rdlink-console"
	defaultLoginMaxFail      = 5
	defaultLoginLockFor      = 15 * time.Minute
	defaultBcryptCost        = 12
	minimumRetentionDays     = 180
	defaultSessionRetention  = 365
	defaultLoginRetention    = 365
	defaultMaxSessionRows    = 200000
	defaultMaxLoginRows      = 50000
	defaultCleanupInterval   = 6 * time.Hour
	minJWTSecretBytes        = 32
	minBootstrapPasswordRune = 12
)

// Env 变量名集中声明，避免散落的字面量。
const (
	EnvListen            = "RDLINK_CONSOLE_LISTEN"
	EnvTrustedProxyCIDRs = "RDLINK_CONSOLE_TRUSTED_PROXY_CIDRS"

	EnvDBDriver       = "RDLINK_CONSOLE_DB_DRIVER"
	EnvDBDSN          = "RDLINK_CONSOLE_DB_DSN"
	EnvDBMaxOpenConns = "RDLINK_CONSOLE_DB_MAX_OPEN_CONNS"
	EnvDBBusyTimeout  = "RDLINK_CONSOLE_DB_BUSY_TIMEOUT"

	EnvJWTSecret          = "RDLINK_CONSOLE_JWT_SECRET"
	EnvTokenTTL           = "RDLINK_CONSOLE_TOKEN_TTL"
	EnvIssuer             = "RDLINK_CONSOLE_TOKEN_ISSUER"
	EnvBootstrapAdminUser = "RDLINK_CONSOLE_BOOTSTRAP_ADMIN_USER"
	EnvBootstrapAdminPass = "RDLINK_CONSOLE_BOOTSTRAP_ADMIN_PASSWORD"
	EnvAllowSelfRegister  = "RDLINK_CONSOLE_ALLOW_SELF_REGISTER"
	EnvLoginMaxFail       = "RDLINK_CONSOLE_LOGIN_MAX_FAIL"
	EnvLoginLockFor       = "RDLINK_CONSOLE_LOGIN_LOCK_FOR"
	EnvBcryptCost         = "RDLINK_CONSOLE_BCRYPT_COST"
	EnvMaskIP             = "RDLINK_CONSOLE_MASK_IP"
	EnvSessionRetention   = "RDLINK_CONSOLE_SESSION_RETENTION_DAYS"
	EnvLoginRetention     = "RDLINK_CONSOLE_LOGIN_RETENTION_DAYS"
	EnvMaxSessionRows     = "RDLINK_CONSOLE_MAX_SESSION_ROWS"
	EnvMaxLoginRows       = "RDLINK_CONSOLE_MAX_LOGIN_ROWS"
	EnvCleanupInterval    = "RDLINK_CONSOLE_CLEANUP_INTERVAL"
	EnvLogLevel           = "RDLINK_CONSOLE_LOG_LEVEL"
	EnvLogFormat          = "RDLINK_CONSOLE_LOG_FORMAT"
	EnvLogAddSource       = "RDLINK_CONSOLE_LOG_ADD_SOURCE"
)

// Load 读取环境变量并返回校验通过的配置。
// 任何一个必需项缺失或非法都会返回错误，调用方应立即退出。
func Load() (*Config, error) {
	var problems []error

	cfg := &Config{
		Server: ServerConfig{
			Listen:            getString(EnvListen, defaultListen),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			ShutdownTimeout:   15 * time.Second,
			TrustedProxyCIDRs: splitCSV(getString(EnvTrustedProxyCIDRs, "")),
		},
		DB: DBConfig{
			Driver:       strings.ToLower(getString(EnvDBDriver, defaultDBDriver)),
			DSN:          getString(EnvDBDSN, defaultDBDSN),
			MaxOpenConns: getInt(EnvDBMaxOpenConns, defaultMaxOpenConns, &problems),
			BusyTimeout:  getDuration(EnvDBBusyTimeout, defaultBusyTimeout, &problems),
		},
		Auth: AuthConfig{
			TokenTTL:               getDuration(EnvTokenTTL, defaultTokenTTL, &problems),
			Issuer:                 getString(EnvIssuer, defaultIssuer),
			BootstrapAdminUser:     strings.TrimSpace(os.Getenv(EnvBootstrapAdminUser)),
			BootstrapAdminPassword: os.Getenv(EnvBootstrapAdminPass),
			AllowSelfRegister:      getBool(EnvAllowSelfRegister, false, &problems),
			LoginMaxFail:           getInt(EnvLoginMaxFail, defaultLoginMaxFail, &problems),
			LoginLockFor:           getDuration(EnvLoginLockFor, defaultLoginLockFor, &problems),
			BcryptCost:             getInt(EnvBcryptCost, defaultBcryptCost, &problems),
		},
		Audit: AuditConfig{
			MaskIP:               getBool(EnvMaskIP, true, &problems),
			SessionRetentionDays: getInt(EnvSessionRetention, defaultSessionRetention, &problems),
			LoginRetentionDays:   getInt(EnvLoginRetention, defaultLoginRetention, &problems),
			MaxSessionRows:       getInt(EnvMaxSessionRows, defaultMaxSessionRows, &problems),
			MaxLoginRows:         getInt(EnvMaxLoginRows, defaultMaxLoginRows, &problems),
			CleanupInterval:      getDuration(EnvCleanupInterval, defaultCleanupInterval, &problems),
		},
		Log: LogConfig{
			Level:     strings.ToLower(getString(EnvLogLevel, "info")),
			Format:    strings.ToLower(getString(EnvLogFormat, "text")),
			AddSource: getBool(EnvLogAddSource, false, &problems),
		},
	}

	// ---- JWT 密钥：必需，无默认值 ----
	secret := os.Getenv(EnvJWTSecret)
	switch {
	case strings.TrimSpace(secret) == "":
		problems = append(problems, fmt.Errorf("%s 未设置：必须显式提供访问令牌签名密钥（长度 >= %d 字节），不得使用内置默认值", EnvJWTSecret, minJWTSecretBytes))
	case len(secret) < minJWTSecretBytes:
		problems = append(problems, fmt.Errorf("%s 长度不足：当前 %d 字节，至少需要 %d 字节", EnvJWTSecret, len(secret), minJWTSecretBytes))
	default:
		cfg.Auth.JWTSecret = []byte(secret)
	}

	// ---- 初始管理员口令：给了用户名就必须给足够强的口令 ----
	if cfg.Auth.BootstrapAdminUser != "" {
		if len([]rune(cfg.Auth.BootstrapAdminPassword)) < minBootstrapPasswordRune {
			problems = append(problems, fmt.Errorf("%s 已设置但 %s 少于 %d 个字符", EnvBootstrapAdminUser, EnvBootstrapAdminPass, minBootstrapPasswordRune))
		}
	} else if cfg.Auth.BootstrapAdminPassword != "" {
		problems = append(problems, errors.New(EnvBootstrapAdminUser+" 为空但设置了初始口令：请同时提供用户名，或两者都留空"))
	}

	// ---- 必要值与区间校验 ----
	if cfg.DB.Driver != "sqlite" {
		problems = append(problems, fmt.Errorf("%s=%q 不受支持：当前仅实现 sqlite", EnvDBDriver, cfg.DB.Driver))
	}
	if strings.TrimSpace(cfg.DB.DSN) == "" {
		problems = append(problems, errors.New(EnvDBDSN+" 不能为空"))
	}
	if _, _, err := net.SplitHostPort(cfg.Server.Listen); err != nil {
		problems = append(problems, fmt.Errorf("%s=%q 不是合法的 host:port：%w", EnvListen, cfg.Server.Listen, err))
	}
	for _, c := range cfg.Server.TrustedProxyCIDRs {
		if _, _, err := net.ParseCIDR(c); err != nil {
			problems = append(problems, fmt.Errorf("%s 中的 %q 不是合法 CIDR：%w", EnvTrustedProxyCIDRs, c, err))
		}
	}
	if cfg.DB.MaxOpenConns <= 0 {
		problems = append(problems, errors.New(EnvDBMaxOpenConns+" 必须为正整数"))
	}
	if cfg.Auth.BcryptCost < 10 || cfg.Auth.BcryptCost > 16 {
		problems = append(problems, fmt.Errorf("%s=%d 超出合理区间 [10,16]", EnvBcryptCost, cfg.Auth.BcryptCost))
	}
	if cfg.Auth.TokenTTL <= 0 {
		problems = append(problems, errors.New(EnvTokenTTL+" 必须为正时长"))
	}
	if cfg.Audit.SessionRetentionDays < minimumRetentionDays {
		problems = append(problems, fmt.Errorf("%s=%d 低于合规下限 %d 天", EnvSessionRetention, cfg.Audit.SessionRetentionDays, minimumRetentionDays))
	}
	if cfg.Audit.LoginRetentionDays < minimumRetentionDays {
		problems = append(problems, fmt.Errorf("%s=%d 低于合规下限 %d 天", EnvLoginRetention, cfg.Audit.LoginRetentionDays, minimumRetentionDays))
	}
	switch cfg.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		problems = append(problems, fmt.Errorf("%s=%q 取值非法（debug/info/warn/error）", EnvLogLevel, cfg.Log.Level))
	}
	switch cfg.Log.Format {
	case "text", "json":
	default:
		problems = append(problems, fmt.Errorf("%s=%q 取值非法（text/json）", EnvLogFormat, cfg.Log.Format))
	}

	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return cfg, nil
}

// MaskIPEnabled 报告是否需要打码 IP。
func (c *Config) MaskIPEnabled() bool { return c.Audit.MaskIP }

// getString 读取字符串环境变量，为空则取默认值。
func getString(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// getInt 读取整数环境变量；缺失取默认值，格式错误则记入 problems。
func getInt(key string, def int, problems *[]error) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		*problems = append(*problems, fmt.Errorf("%s=%q 不是合法整数：%w", key, raw, err))
		return def
	}
	return n
}

// getBool 读取布尔环境变量；接受 1/0/true/false/yes/no/on/off。
func getBool(key string, def bool, problems *[]error) bool {
	raw := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if raw == "" {
		return def
	}
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		*problems = append(*problems, fmt.Errorf("%s=%q 不是合法布尔值", key, raw))
		return def
	}
}

// getDuration 读取时长环境变量（time.ParseDuration 语法，如 12h、30m、5s）。
func getDuration(key string, def time.Duration, problems *[]error) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		*problems = append(*problems, fmt.Errorf("%s=%q 不是合法时长（如 12h / 30m）：%w", key, raw, err))
		return def
	}
	return d
}

// splitCSV 按逗号切分并去除空白项。
func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
