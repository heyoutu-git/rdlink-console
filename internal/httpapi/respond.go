package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/heyoutu-git/rdlink-console/internal/auth"
	"github.com/heyoutu-git/rdlink-console/internal/model"
	"github.com/heyoutu-git/rdlink-console/internal/service"
	"github.com/heyoutu-git/rdlink-console/internal/store"
)

// maxRequestBody 限制请求体大小，避免超大负载耗尽内存。
//
// 500 条会话记录（每条含主机名与原因）通常远小于 1 MiB，2 MiB 留足余量。
const maxRequestBody = 2 << 20

// decodeJSON 解析请求体，并施加大小上限与未知字段拒绝。
//
// DisallowUnknownFields 是刻意的：字段拼错时应当报错，
// 而不是静默丢字段造成留痕缺列（这正是 R-14「字段漂移」的温床）。
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// 只允许单个 JSON 文档，多余的尾随内容视为错误。
	if dec.More() {
		return errors.New("请求体包含多个 JSON 文档")
	}
	return nil
}

// writeJSON 输出 JSON 响应。
func writeJSON(w http.ResponseWriter, log *slog.Logger, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if payload == nil {
		return
	}
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		// 响应已开始写出，无法再改状态码，只能记录。
		log.Error("写出响应失败", "err", err)
	}
}

// writeError 输出统一错误响应。
//
// message 必须是**面向调用方的可读说明**，不得包含内部错误细节、堆栈或配置值。
func writeError(w http.ResponseWriter, log *slog.Logger, status int, code, message string) {
	writeJSON(w, log, status, model.ErrorResponse{Error: code, Message: message})
}

// mapServiceError 把业务层错误映射为 HTTP 状态码与对外错误码。
//
// 映射原则：认证问题一律 401（不泄露账号是否存在）、权限问题 403、
// 资源不存在 404、冲突 409、输入问题 400、其余 500（细节只进日志）。
func mapServiceError(err error) (status int, code string, message string) {
	switch {
	case err == nil:
		return http.StatusOK, "", ""

	case errors.Is(err, auth.ErrInvalidCredentials):
		return http.StatusUnauthorized, "invalid_credentials", "用户名或口令不正确"

	case errors.Is(err, auth.ErrInvalidToken):
		return http.StatusUnauthorized, "invalid_token", "访问令牌无效或已过期"

	case errors.Is(err, auth.ErrAccountDisabled):
		return http.StatusForbidden, "account_disabled", "账号已停用"

	case errors.Is(err, auth.Err2FARequired):
		// 口令已通过、缺验证码：401 + 专用码，客户端据此弹出验证码输入框。
		return http.StatusUnauthorized, "2fa_required", "该账号已开启双重验证，请输入验证码"

	case errors.Is(err, auth.Err2FAInvalid):
		return http.StatusUnauthorized, "2fa_invalid_code", "验证码不正确或已过期"

	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "not_found", "资源不存在"

	case errors.Is(err, store.ErrConflict):
		return http.StatusConflict, "conflict", "资源已存在"

	case errors.Is(err, service.ErrEmptyBatch):
		return http.StatusBadRequest, "empty_batch", "上报内容为空"

	case errors.Is(err, service.ErrBatchTooLarge):
		return http.StatusRequestEntityTooLarge, "batch_too_large", "单次上报条数超过上限"

	default:
		return http.StatusInternalServerError, "internal_error", "服务内部错误"
	}
}

// failFromError 是 handler 的统一错误出口。
//
// 5xx 会额外记录完整错误（服务端可查），但**不回传**给客户端。
func failFromError(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error) {
	status, code, msg := mapServiceError(err)
	if status >= http.StatusInternalServerError {
		log.Error("请求处理失败",
			"method", r.Method,
			"path", r.URL.Path,
			"request_id", RequestIDFrom(r.Context()),
			"err", err,
		)
	} else {
		log.Debug("请求被拒绝",
			"method", r.Method,
			"path", r.URL.Path,
			"status", status,
			"code", code,
		)
	}
	writeError(w, log, status, code, msg)
}
