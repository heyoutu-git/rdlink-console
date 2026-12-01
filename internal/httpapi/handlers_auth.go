package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/heyoutu-git/rdlink-console/internal/auth"
	"github.com/heyoutu-git/rdlink-console/internal/model"
)

// createAccountRequest 是管理员创建账号的请求体。
type createAccountRequest struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name,omitempty"`
	Password    string `json:"password"`
	Role        string `json:"role,omitempty"`
}

// changePasswordRequest 是修改自身口令的请求体。
type changePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

// login 处理账号登录（FR-11-5 / FR-11-6）。
//
// 无论成功或失败都会产生登录留痕（由业务层写入），
// 但对外错误信息统一为"用户名或口令不正确"。
func (h *handler) login(w http.ResponseWriter, r *http.Request) {
	var req model.LoginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, h.log, http.StatusBadRequest, "invalid_body", "请求体不是合法 JSON")
		return
	}
	meta := requestMeta(r, h.resolver)
	// 设备标识双向合并：请求体优先，其次取 HTTP 头。
	// 两者都要带上，因为登录留痕需要记录设备标识（FR-11-6）。
	if v := strings.TrimSpace(req.DeviceID); v != "" {
		meta.DeviceID = v
	} else {
		req.DeviceID = meta.DeviceID
	}
	if v := strings.TrimSpace(req.MyID); v != "" {
		meta.MyID = v
	} else {
		req.MyID = meta.MyID
	}

	resp, err := h.svc.Account().Login(r.Context(), &req, meta)
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, resp)
}

// register 处理自助注册（仅当服务端开启 AllowSelfRegister 时可用）。
//
// 注册成功即登录：响应与 /auth/login 完全同构（含令牌），
// 客户端无需二次请求；失败时错误码区分 self_register_disabled
// （403 策略拒绝）与 invalid_input（400 字段非法）。
func (h *handler) register(w http.ResponseWriter, r *http.Request) {
	var req model.RegisterRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, h.log, http.StatusBadRequest, "invalid_body", "请求体不是合法 JSON")
		return
	}
	meta := requestMeta(r, h.resolver)
	// 设备标识双向合并，口径与 login 一致（注册留痕也要能关联设备）。
	if v := strings.TrimSpace(req.DeviceID); v != "" {
		meta.DeviceID = v
	} else {
		req.DeviceID = meta.DeviceID
	}
	if v := strings.TrimSpace(req.MyID); v != "" {
		meta.MyID = v
	} else {
		req.MyID = meta.MyID
	}

	resp, err := h.svc.Account().Register(r.Context(), &req, meta)
	if err != nil {
		// 注意顺序：策略拒绝必须先于 isPlainInputError 判断，
		// 否则会被误归为 400 输入错误。
		if errors.Is(err, auth.ErrSelfRegisterDisabled) {
			writeError(w, h.log, http.StatusForbidden,
				"self_register_disabled", "本控制台未开放自助注册，请联系管理员创建账号")
			return
		}
		if isPlainInputError(err) {
			writeError(w, h.log, http.StatusBadRequest, "invalid_input", err.Error())
			return
		}
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusCreated, resp)
}

// logout 吊销当前令牌（FR-11-10）。
func (h *handler) logout(w http.ResponseWriter, r *http.Request) {
	claims, ok := ClaimsFrom(r.Context())
	if !ok {
		writeError(w, h.log, http.StatusUnauthorized, "invalid_token", "访问令牌无效或已过期")
		return
	}
	if err := h.svc.Account().Logout(r.Context(), claims, requestMeta(r, h.resolver)); err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// meResponse 描述当前账号。
type meResponse struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name,omitempty"`
	Role        string `json:"role"`
	// TOTPEnabled 供客户端展示双重验证状态（不回传密钥本身）。
	TOTPEnabled bool `json:"totp_enabled"`
}

// me 返回当前令牌对应的账号信息。
func (h *handler) me(w http.ResponseWriter, r *http.Request) {
	acc, ok := AccountFrom(r.Context())
	if !ok || acc == nil {
		writeError(w, h.log, http.StatusUnauthorized, "invalid_token", "访问令牌无效或已过期")
		return
	}
	writeJSON(w, h.log, http.StatusOK, meResponse{
		ID:          acc.ID,
		Username:    acc.Username,
		DisplayName: acc.DisplayName,
		Role:        acc.Role,
		TOTPEnabled: acc.TOTPEnabled,
	})
}

// setup2FA 开启双重验证第一步：生成密钥（落库未启用），一次性返回。
func (h *handler) setup2FA(w http.ResponseWriter, r *http.Request) {
	acc, ok := AccountFrom(r.Context())
	if !ok || acc == nil {
		writeError(w, h.log, http.StatusUnauthorized, "invalid_token", "访问令牌无效或已过期")
		return
	}
	resp, err := h.svc.Account().Setup2FA(r.Context(), acc.ID)
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, resp)
}

// enable2FA 第二步：回填验证器验证码，通过后启用。
func (h *handler) enable2FA(w http.ResponseWriter, r *http.Request) {
	acc, ok := AccountFrom(r.Context())
	if !ok || acc == nil {
		writeError(w, h.log, http.StatusUnauthorized, "invalid_token", "访问令牌无效或已过期")
		return
	}
	var req model.TOTPEnableRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, h.log, http.StatusBadRequest, "invalid_body", "请求体不是合法 JSON")
		return
	}
	if err := h.svc.Account().Enable2FA(r.Context(), acc.ID, req.Code); err != nil {
		if isPlainInputError(err) {
			writeError(w, h.log, http.StatusBadRequest, "invalid_input", err.Error())
			return
		}
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, map[string]string{
		"status":  "ok",
		"message": "双重验证已开启，下次登录需输入验证码",
	})
}

// disable2FA 关闭双重验证：需口令确认本人。
func (h *handler) disable2FA(w http.ResponseWriter, r *http.Request) {
	acc, ok := AccountFrom(r.Context())
	if !ok || acc == nil {
		writeError(w, h.log, http.StatusUnauthorized, "invalid_token", "访问令牌无效或已过期")
		return
	}
	var req model.TOTPDisableRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, h.log, http.StatusBadRequest, "invalid_body", "请求体不是合法 JSON")
		return
	}
	err := h.svc.Account().Disable2FA(r.Context(), acc.ID, req.Password)
	if err != nil {
		if isPlainInputError(err) {
			writeError(w, h.log, http.StatusBadRequest, "invalid_input", err.Error())
			return
		}
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, map[string]string{
		"status":  "ok",
		"message": "双重验证已关闭",
	})
}

// createAccount 由管理员创建账号。
func (h *handler) createAccount(w http.ResponseWriter, r *http.Request) {
	var req createAccountRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, h.log, http.StatusBadRequest, "invalid_body", "请求体不是合法 JSON")
		return
	}
	acc, err := h.svc.Account().CreateAccount(r.Context(),
		req.Username, req.DisplayName, req.Password, req.Role)
	if err != nil {
		if isPlainInputError(err) {
			writeError(w, h.log, http.StatusBadRequest, "invalid_input", err.Error())
			return
		}
		failFromError(w, r, h.log, err)
		return
	}
	// 只回显非敏感字段，绝不回传口令或哈希。
	writeJSON(w, h.log, http.StatusCreated, meResponse{
		ID:          acc.ID,
		Username:    acc.Username,
		DisplayName: acc.DisplayName,
		Role:        acc.Role,
	})
}

// changePassword 修改当前账号口令，并使既有令牌全部失效。
func (h *handler) changePassword(w http.ResponseWriter, r *http.Request) {
	acc, ok := AccountFrom(r.Context())
	if !ok || acc == nil {
		writeError(w, h.log, http.StatusUnauthorized, "invalid_token", "访问令牌无效或已过期")
		return
	}
	var req changePasswordRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, h.log, http.StatusBadRequest, "invalid_body", "请求体不是合法 JSON")
		return
	}
	err := h.svc.Account().ChangePassword(r.Context(), acc.ID, req.OldPassword, req.NewPassword)
	if err != nil {
		if isPlainInputError(err) {
			writeError(w, h.log, http.StatusBadRequest, "invalid_input", err.Error())
			return
		}
		failFromError(w, r, h.log, err)
		return
	}
	// 改密后当前令牌也已失效，提示客户端重新登录。
	writeJSON(w, h.log, http.StatusOK, map[string]string{
		"status":  "ok",
		"message": "口令已修改，所有既有令牌已失效，请重新登录",
	})
}

// isPlainInputError 判断是否为业务层返回的纯输入校验错误
// （这类错误信息本身即面向用户，可直接回传）。
func isPlainInputError(err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials),
		errors.Is(err, auth.ErrInvalidToken),
		errors.Is(err, auth.ErrAccountDisabled):
		return false
	}
	return true
}
