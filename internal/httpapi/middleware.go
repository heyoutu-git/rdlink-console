package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/heyoutu-git/rdlink-console/internal/auth"
	"github.com/heyoutu-git/rdlink-console/internal/model"
	"github.com/heyoutu-git/rdlink-console/internal/service"
)

// Middleware 是标准的 HTTP 中间件签名。
type Middleware func(http.Handler) http.Handler

// chain 按声明顺序把中间件套在 handler 外层：chain(h, a, b) 的执行顺序是 a -> b -> h。
func chain(h http.Handler, mws ...Middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// ---- 请求上下文键 ----

type ctxKey int

const (
	ctxKeyRequestID ctxKey = iota
	ctxKeyAccount
	ctxKeyClaims
)

// RequestIDFrom 从上下文取出请求 ID；不存在时返回空串。
func RequestIDFrom(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyRequestID).(string); ok {
		return v
	}
	return ""
}

// AccountFrom 从上下文取出已认证账号。
func AccountFrom(ctx context.Context) (*model.Account, bool) {
	v, ok := ctx.Value(ctxKeyAccount).(*model.Account)
	return v, ok
}

// ClaimsFrom 从上下文取出已认证令牌声明。
func ClaimsFrom(ctx context.Context) (*auth.Claims, bool) {
	v, ok := ctx.Value(ctxKeyClaims).(*auth.Claims)
	return v, ok
}

// ---- 中间件实现 ----

// recoverPanic 捕获 handler 中的 panic，返回 500 且不泄露堆栈。
func recoverPanic(log *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					log.Error("请求处理发生 panic",
						"method", r.Method,
						"path", r.URL.Path,
						"request_id", RequestIDFrom(r.Context()),
						"panic", rec,
					)
					writeError(w, log, http.StatusInternalServerError, "internal_error", "服务内部错误")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// withRequestID 为每个请求生成唯一 ID，写入上下文与响应头，便于串联日志。
func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := auth.RandomID()
		if err != nil || id == "" {
			id = "unknown"
		}
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKeyRequestID, id)))
	})
}

// statusRecorder 记录响应状态码与字节数，供访问日志使用。
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += n
	return n, err
}

// accessLog 记录访问日志。
//
// 脱敏约定（FR-11-10）：只记录方法、路径、状态、耗时、来源 IP、请求 ID；
// **不记录请求体、不记录 Authorization 头、不记录查询串原文**
// （查询串可能含令牌；如需排障请用路径与请求 ID 关联）。
func accessLog(log *slog.Logger, resolver *Resolver) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w}
			next.ServeHTTP(rec, r)

			if rec.status == 0 {
				rec.status = http.StatusOK
			}
			level := slog.LevelInfo
			switch {
			case rec.status >= 500:
				level = slog.LevelError
			case rec.status >= 400:
				level = slog.LevelWarn
			}
			log.Log(r.Context(), level, "http",
				"method", r.Method,
				"path", r.URL.Path,
				"status", rec.status,
				"bytes", rec.bytes,
				"duration_ms", time.Since(start).Milliseconds(),
				"client_ip", resolver.ClientIP(r),
				"request_id", RequestIDFrom(r.Context()),
			)
		})
	}
}

// requireAuth 校验 Bearer 令牌，并把账号与声明注入上下文。
//
// 失败一律返回 401 且不区分原因（令牌无效 / 账号停用 / 账号不存在），
// 避免向未授权方泄露账号状态。
func requireAuth(accounts service.AccountService, log *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := bearerToken(r)
			if token == "" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="rdlink-console"`)
				writeError(w, log, http.StatusUnauthorized, "missing_token", "缺少访问令牌")
				return
			}
			acc, claims, err := accounts.Authenticate(r.Context(), token)
			if err != nil {
				w.Header().Set("WWW-Authenticate", `Bearer realm="rdlink-console", error="invalid_token"`)
				failFromError(w, r, log, err)
				return
			}
			ctx := context.WithValue(r.Context(), ctxKeyAccount, acc)
			ctx = context.WithValue(ctx, ctxKeyClaims, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// requireAdmin 要求已认证账号具备管理员角色。
func requireAdmin(log *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			acc, ok := AccountFrom(r.Context())
			if !ok || acc == nil {
				writeError(w, log, http.StatusUnauthorized, "missing_token", "缺少访问令牌")
				return
			}
			if !acc.IsAdmin() {
				writeError(w, log, http.StatusForbidden, "forbidden", "需要管理员权限")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// bearerToken 从 Authorization 头提取 Bearer 令牌。
func bearerToken(r *http.Request) string {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		return ""
	}
	const prefix = "bearer "
	if len(raw) <= len(prefix) || !strings.EqualFold(raw[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(raw[len(prefix):])
}

// requestMeta 从请求构造留痕上下文。
func requestMeta(r *http.Request, resolver *Resolver) service.RequestMeta {
	return service.RequestMeta{
		SourceIP:  resolver.ClientIP(r),
		UserAgent: r.Header.Get("User-Agent"),
		DeviceID:  strings.TrimSpace(r.Header.Get("X-RDLink-Device-Id")),
		MyID:      strings.TrimSpace(r.Header.Get("X-RDLink-My-Id")),
	}
}
