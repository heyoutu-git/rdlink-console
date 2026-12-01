// Package service 是业务层。
//
// 分层约定（对齐 PRD §5.3「服务层接口化」的设计**意图**，但按 Go 惯例落地）：
//
//	PRD 概念            | 本包落地方式
//	-------------------|--------------------------------------------------
//	IXxxService 接口    | 本文件导出的 AccountService / AuditService / QueryService
//	XxxServiceImpl     | 未导出类型 accountService / auditService / queryService
//	ServiceLocator     | New(Deps) Service —— 唯一的装配入口
//
// 关键点：**实现类型不导出**，外部只能通过接口使用（`New` 返回接口），
// 从而既拿到"面向接口编程"的收益（可替换、可 mock），
// 又避免 Go 里为每个实现单独建包、建目录的样板开销。
package service

import (
	"context"
	"log/slog"
	"time"

	"github.com/heyoutu-git/rdlink-console/internal/auth"
	"github.com/heyoutu-git/rdlink-console/internal/config"
	"github.com/heyoutu-git/rdlink-console/internal/model"
	"github.com/heyoutu-git/rdlink-console/internal/store"
)

// Deps 是业务层的依赖集合，由 cmd 层手工装配后传入。
//
// 所有可变依赖（时钟）都显式注入，便于单元测试构造确定性场景。
type Deps struct {
	Store  *store.Store
	Issuer *auth.Issuer
	Cfg    *config.Config
	Log    *slog.Logger
	// Now 返回当前时间；为 nil 时使用 time.Now。
	Now func() time.Time
}

// Service 聚合控制台的全部业务能力。
type Service interface {
	Account() AccountService
	Audit() AuditService
	Query() QueryService
}

// RequestMeta 描述一次请求的来源上下文，用于留痕与脱敏。
//
// SourceIP 必须由 HTTP 层按受信代理策略计算后传入，业务层不再二次推断，
// 避免各处对 X-Forwarded-For 的理解不一致（R-12）。
type RequestMeta struct {
	SourceIP  string
	UserAgent string
	DeviceID  string
	MyID      string
}

// AccountService 负责账号生命周期与令牌。
type AccountService interface {
	// Bootstrap 在库中无任何账号时创建初始管理员。
	// 返回 created=true 表示本次创建了账号；第二个返回值是该账号的明文口令
	// （仅在自动生成时非空，用于打印一次；**绝不落盘、绝不入库**）。
	Bootstrap(ctx context.Context) (created bool, generatedPassword string, err error)

	// Login 校验凭据并签发令牌。
	// 无论成功失败都会写入一条登录留痕（FR-11-6）。
	Login(ctx context.Context, req *model.LoginRequest, meta RequestMeta) (*model.LoginResponse, error)

	// Register 自助注册（仅当 Auth.AllowSelfRegister 开启时可用）。
	// 注册成功即登录：复用 Login 完成令牌签发与登录留痕，一次请求返回令牌。
	// 关闭开关时返回 auth.ErrSelfRegisterDisabled；用户名冲突返回可展示错误。
	Register(ctx context.Context, req *model.RegisterRequest, meta RequestMeta) (*model.LoginResponse, error)

	// Authenticate 校验访问令牌，返回账号与声明。
	// 失败返回 auth.ErrInvalidToken / auth.ErrAccountDisabled / store.ErrNotFound。
	Authenticate(ctx context.Context, rawToken string) (*model.Account, *auth.Claims, error)

	// Logout 吊销当前令牌（FR-11-10）并写登录留痕。
	Logout(ctx context.Context, claims *auth.Claims, meta RequestMeta) error

	// CreateAccount 由管理员创建账号。
	CreateAccount(ctx context.Context, username, displayName, password, role string) (*model.Account, error)

	// ChangePassword 修改口令，并使该账号既有令牌全部失效。
	ChangePassword(ctx context.Context, accountID int64, oldPassword, newPassword string) error

	// Setup2FA 开启双重验证第一步：生成新密钥落库（未启用），返回一次性展示的
	// 密钥与 otpauth URI。已开启状态下调用返回冲突。
	Setup2FA(ctx context.Context, accountID int64) (*model.TOTPSetupResponse, error)

	// Enable2FA 第二步：校验验证器当前验证码，通过后正式启用。
	Enable2FA(ctx context.Context, accountID int64, code string) error

	// Disable2FA 关闭双重验证（需口令确认本人），密钥一并清空。
	Disable2FA(ctx context.Context, accountID int64, password string) error
}

// AuditService 接收客户端上报的留痕数据（FR-11-7）。
type AuditService interface {
	// ReportSessions 幂等写入会话留痕；返回逐条结果供客户端出队。
	ReportSessions(ctx context.Context, items []model.SessionReportItem, meta RequestMeta) (*model.BatchResponse, error)

	// ReportLogins 幂等写入登录留痕。
	ReportLogins(ctx context.Context, items []model.LoginReportItem, meta RequestMeta) (*model.BatchResponse, error)
}

// QueryService 提供留痕的集中检索与导出（FR-11-9）。
type QueryService interface {
	Sessions(ctx context.Context, q model.SessionQuery) (*model.SessionListResponse, error)
	Logins(ctx context.Context, q model.LoginQuery) (*model.LoginListResponse, error)
	Stats(ctx context.Context, q model.SessionQuery) (model.SessionStats, error)
	Devices(ctx context.Context, limit, offset int) ([]model.Device, int64, error)
	AuditEvents(ctx context.Context, limit, offset int) ([]model.AuditEvent, error)
	ExportSessions(ctx context.Context, q model.SessionQuery, format ExportFormat) (*ExportResult, error)
	ExportLogins(ctx context.Context, q model.LoginQuery, format ExportFormat) (*ExportResult, error)
}

// ExportFormat 是导出文件格式。
type ExportFormat string

// 支持的导出格式。
const (
	// FormatCSV 逗号分隔，带 UTF-8 BOM 以便 Excel 正确识别中文。
	FormatCSV ExportFormat = "csv"
	// FormatJSON JSON 数组。
	FormatJSON ExportFormat = "json"
)

// Valid 报告格式是否受支持。
func (f ExportFormat) Valid() bool { return f == FormatCSV || f == FormatJSON }

// ExportResult 是导出产物。
type ExportResult struct {
	Data        []byte
	ContentType string
	Filename    string
	// RowCount 是实际导出的行数，用于日志与响应头。
	RowCount int
}

// service 是 Service 的默认实现，持有各子服务。
type service struct {
	account *accountService
	audit   *auditService
	query   *queryService
}

// New 装配并返回业务层。这是唯一的装配入口（对应 PRD 的 ServiceLocator 角色）。
func New(deps Deps) (Service, error) {
	if deps.Store == nil {
		return nil, errMissingDependency("Store")
	}
	if deps.Issuer == nil {
		return nil, errMissingDependency("Issuer")
	}
	if deps.Cfg == nil {
		return nil, errMissingDependency("Cfg")
	}
	log := deps.Log
	if log == nil {
		log = slog.Default()
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}

	base := base{deps: deps, log: log, now: now}
	return &service{
		account: &accountService{base: base},
		audit:   &auditService{base: base},
		query:   &queryService{base: base},
	}, nil
}

func (s *service) Account() AccountService { return s.account }
func (s *service) Audit() AuditService     { return s.audit }
func (s *service) Query() QueryService     { return s.query }

// base 承载各子服务共用的依赖与小工具。
//
// 用值语义嵌入（非指针），避免子服务各自持有一份配置副本导致不一致。
type base struct {
	deps Deps
	log  *slog.Logger
	now  func() time.Time
}

// nowMs 是"当前毫秒时间戳"的唯一来源，保证同一请求内时间一致。
func (b base) nowMs() int64 { return b.now().UnixMilli() }

// store 便捷访问器。
func (b base) store() *store.Store { return b.deps.Store }

// retentionPolicy 把配置转换为存储层保留策略。
func (b base) retentionPolicy() store.RetentionPolicy {
	a := b.deps.Cfg.Audit
	return store.RetentionPolicy{
		SessionDays:    a.SessionRetentionDays,
		LoginDays:      a.LoginRetentionDays,
		AuditDays:      180, // PRD §3.9 保留期表：audit_log 180 天
		MaxSessionRows: a.MaxSessionRows,
		MaxLoginRows:   a.MaxLoginRows,
		MaxAuditRows:   5000,
	}
}

// maskIP 按配置决定是否对 IP 打码。
func (b base) maskIP(raw string) string {
	if !b.deps.Cfg.Audit.MaskIP {
		return raw
	}
	return model.MaskIP(raw)
}

// errMissingDependency 统一依赖缺失错误。
func errMissingDependency(name string) error {
	return &dependencyError{name: name}
}

type dependencyError struct{ name string }

func (e *dependencyError) Error() string {
	return "service: 缺少必需依赖 " + e.name
}
