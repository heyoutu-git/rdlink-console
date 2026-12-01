package httpapi

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/heyoutu-git/rdlink-console/internal/config"
	"github.com/heyoutu-git/rdlink-console/internal/service"
)

// RouterDeps 是构造路由所需的依赖。
type RouterDeps struct {
	Service service.Service
	Config  *config.Config
	Log     *slog.Logger
	// Version 是构建时注入的版本号（见 cmd 的 ldflags）。
	Version string
}

// NewRouter 装配全部路由与中间件。
//
// 路由表（对齐 PRD FR-11）：
//
//	方法   路径                        认证      用途
//	------ --------------------------- -------- ---------------------------------
//	GET    /healthz                    —        存活探测
//	GET    /api/v1/version             —        版本信息
//	POST   /api/v1/auth/login          —        账号登录（FR-11-5/6）
//	POST   /api/v1/auth/register       —        自助注册（受 ALLOW_SELF_REGISTER 门控，默认关闭）
//	POST   /api/v1/auth/logout         令牌      登出即失效（FR-11-10）
//	GET    /api/v1/me                  令牌      当前账号信息
//	POST   /api/v1/accounts/password   令牌      修改自身口令
//	POST   /api/v1/accounts/2fa/setup  令牌      双重验证：生成密钥（FR-11-2FA）
//	POST   /api/v1/accounts/2fa/enable 令牌      双重验证：验码启用（FR-11-2FA）
//	POST   /api/v1/accounts/2fa/disable 令牌     双重验证：口令确认关闭（FR-11-2FA)
//	POST   /api/v1/accounts            令牌+管理员 创建账号
//	POST   /api/v1/audit/sessions      令牌      会话留痕上报（幂等，FR-11-7）
//	POST   /api/v1/audit/logins        令牌      登录留痕上报（幂等）
//	GET    /api/v1/sessions            令牌      会话检索（FR-11-9）
//	GET    /api/v1/sessions/stats      令牌      会话统计
//	GET    /api/v1/sessions/export     令牌      会话导出（FR-11-4）
//	GET    /api/v1/logins              令牌      登录记录检索
//	GET    /api/v1/logins/export       令牌      登录记录导出
//	GET    /api/v1/devices             令牌      设备画像列表
//	GET    /api/v1/audit-events        令牌+管理员 服务端审计事件
func NewRouter(deps RouterDeps) (http.Handler, error) {
	if deps.Service == nil {
		return nil, fmt.Errorf("httpapi: Service 不能为空")
	}
	if deps.Config == nil {
		return nil, fmt.Errorf("httpapi: Config 不能为空")
	}
	log := deps.Log
	if log == nil {
		log = slog.Default()
	}
	resolver, err := NewResolver(deps.Config.Server.TrustedProxyCIDRs)
	if err != nil {
		return nil, fmt.Errorf("httpapi: 解析受信代理网段失败: %w", err)
	}
	if !resolver.TrustsProxy() {
		log.Warn("未配置受信代理网段，转发头（X-Forwarded-For / X-Real-IP）一律忽略；" +
			"若部署在反向代理之后，请设置 RDLINK_CONSOLE_TRUSTED_PROXY_CIDRS，否则所有请求的来源 IP 都会是代理地址")
	}

	h := &handler{svc: deps.Service, resolver: resolver, log: log}

	authMW := requireAuth(deps.Service.Account(), log)
	adminMW := requireAdmin(log)

	mux := http.NewServeMux()

	// ---- 公共端点 ----
	mux.HandleFunc("GET /healthz", h.health)
	mux.HandleFunc("GET /api/v1/version", h.version(deps.Version))
	mux.HandleFunc("POST /api/v1/auth/login", h.login)
	mux.HandleFunc("POST /api/v1/auth/register", h.register)

	// ---- 需登录 ----
	mux.Handle("POST /api/v1/auth/logout", chain(http.HandlerFunc(h.logout), authMW))
	mux.Handle("GET /api/v1/me", chain(http.HandlerFunc(h.me), authMW))
	mux.Handle("POST /api/v1/accounts/password", chain(http.HandlerFunc(h.changePassword), authMW))
	mux.Handle("POST /api/v1/accounts/2fa/setup", chain(http.HandlerFunc(h.setup2FA), authMW))
	mux.Handle("POST /api/v1/accounts/2fa/enable", chain(http.HandlerFunc(h.enable2FA), authMW))
	mux.Handle("POST /api/v1/accounts/2fa/disable", chain(http.HandlerFunc(h.disable2FA), authMW))

	mux.Handle("POST /api/v1/audit/sessions", chain(http.HandlerFunc(h.reportSessions), authMW))
	mux.Handle("POST /api/v1/audit/logins", chain(http.HandlerFunc(h.reportLogins), authMW))

	mux.Handle("GET /api/v1/sessions", chain(http.HandlerFunc(h.listSessions), authMW))
	mux.Handle("GET /api/v1/sessions/stats", chain(http.HandlerFunc(h.sessionStats), authMW))
	mux.Handle("GET /api/v1/sessions/export", chain(http.HandlerFunc(h.exportSessions), authMW))
	mux.Handle("GET /api/v1/logins", chain(http.HandlerFunc(h.listLogins), authMW))
	mux.Handle("GET /api/v1/logins/export", chain(http.HandlerFunc(h.exportLogins), authMW))
	mux.Handle("GET /api/v1/devices", chain(http.HandlerFunc(h.listDevices), authMW))

	// ---- 需管理员 ----
	mux.Handle("POST /api/v1/accounts", chain(http.HandlerFunc(h.createAccount), authMW, adminMW))
	mux.Handle("GET /api/v1/audit-events", chain(http.HandlerFunc(h.listAuditEvents), authMW, adminMW))

	// ---- 全局中间件（最外层先执行）----
	return chain(mux,
		recoverPanic(log),
		withRequestID,
		accessLog(log, resolver),
	), nil
}
