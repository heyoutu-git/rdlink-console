package model

import (
	"fmt"
	"net"
	"strings"
	"unicode/utf8"
)

// 字段长度约束。集中声明，便于与客户端校验规则对齐。
const (
	MaxIDLen       = 64
	MaxPlatformLen = 32
	MaxHostnameLen = 128
	MaxReasonLen   = 512
	MaxIPLen       = 64
	MaxDeviceIDLen = 128
	MaxAccountLen  = 128
	MaxAPIServer   = 255
	// MaxBatchItems 限制单次补传的条数，防止超大请求打满内存。
	MaxBatchItems = 500
)

// SessionReportItem 是客户端上报的单条会话记录。
//
// 字段与 PRD §6.2 session_record 一一对应；服务端附加字段不在此结构内。
type SessionReportItem struct {
	SessionID          string `json:"session_id"`
	Direction          int    `json:"direction"`
	AccountID          *int64 `json:"account_id,omitempty"`
	ControllerID       string `json:"controller_id"`
	ControllerPlatform string `json:"controller_platform,omitempty"`
	ControlledID       string `json:"controlled_id"`
	ControlledPlatform string `json:"controlled_platform,omitempty"`
	ControlledHostname string `json:"controlled_hostname,omitempty"`
	LinkType           int    `json:"link_type"`
	StartedAt          int64  `json:"started_at"`
	EndedAt            *int64 `json:"ended_at,omitempty"`
	DurationMs         *int64 `json:"duration_ms,omitempty"`
	Result             int    `json:"result"`
	FailReason         string `json:"fail_reason,omitempty"`
	LocalIP            string `json:"local_ip,omitempty"`
	RemoteIP           string `json:"remote_ip,omitempty"`
	DeviceID           string `json:"device_id,omitempty"`
}

// Validate 校验上报字段并返回规范化后的领域对象。
//
// 采取**严格拒绝**策略：字段非法即拒绝该条，不做静默修正，
// 以免把错误数据写进留痕（留痕的价值在于可信）。
func (r *SessionReportItem) Validate() (*SessionRecord, error) {
	var problems []error

	sid := strings.TrimSpace(r.SessionID)
	if sid == "" {
		problems = append(problems, fmt.Errorf("session_id 不能为空"))
	} else if len(sid) > MaxIDLen {
		problems = append(problems, fmt.Errorf("session_id 长度 %d 超过上限 %d", len(sid), MaxIDLen))
	} else if !isSafeToken(sid) {
		problems = append(problems, fmt.Errorf("session_id 含非法字符（仅允许字母、数字、-、_、.）"))
	}

	dir := Direction(r.Direction)
	if !dir.Valid() {
		problems = append(problems, fmt.Errorf("direction=%d 非法（0=出站 1=入站）", r.Direction))
	}

	ctrl := strings.TrimSpace(r.ControllerID)
	controlled := strings.TrimSpace(r.ControlledID)
	if ctrl == "" {
		problems = append(problems, fmt.Errorf("controller_id 不能为空"))
	} else if len(ctrl) > MaxIDLen {
		problems = append(problems, fmt.Errorf("controller_id 长度超限"))
	}
	if controlled == "" {
		problems = append(problems, fmt.Errorf("controlled_id 不能为空"))
	} else if len(controlled) > MaxIDLen {
		problems = append(problems, fmt.Errorf("controlled_id 长度超限"))
	}

	if r.StartedAt <= 0 {
		problems = append(problems, fmt.Errorf("started_at 必须为正的毫秒时间戳"))
	}
	if r.EndedAt != nil {
		if *r.EndedAt <= 0 {
			problems = append(problems, fmt.Errorf("ended_at 若存在必须为正的毫秒时间戳"))
		} else if r.StartedAt > 0 && *r.EndedAt < r.StartedAt {
			problems = append(problems, fmt.Errorf("ended_at 早于 started_at"))
		}
	}
	if r.DurationMs != nil && *r.DurationMs < 0 {
		problems = append(problems, fmt.Errorf("duration_ms 不能为负"))
	}

	res := SessionResult(r.Result)
	if !res.Valid() {
		problems = append(problems, fmt.Errorf("result=%d 非法（0=成功 1=失败 2=中断）", r.Result))
	}
	link := LinkType(r.LinkType)
	if !link.Valid() {
		problems = append(problems, fmt.Errorf("link_type=%d 非法（0=未知 1=直连 2=中继）", r.LinkType))
	}

	if !fitLen(r.ControllerPlatform, MaxPlatformLen) {
		problems = append(problems, fmt.Errorf("controller_platform 超长"))
	}
	if !fitLen(r.ControlledPlatform, MaxPlatformLen) {
		problems = append(problems, fmt.Errorf("controlled_platform 超长"))
	}
	if !fitLen(r.ControlledHostname, MaxHostnameLen) {
		problems = append(problems, fmt.Errorf("controlled_hostname 超长"))
	}
	if !fitLen(r.FailReason, MaxReasonLen) {
		problems = append(problems, fmt.Errorf("fail_reason 超长"))
	}
	if !fitLen(r.LocalIP, MaxIPLen) || !fitLen(r.RemoteIP, MaxIPLen) {
		problems = append(problems, fmt.Errorf("ip 字段超长"))
	}
	if !fitLen(r.DeviceID, MaxDeviceIDLen) {
		problems = append(problems, fmt.Errorf("device_id 超长"))
	}

	if len(problems) > 0 {
		return nil, fmt.Errorf("会话记录校验失败: %w", joinErrs(problems))
	}

	return &SessionRecord{
		SessionID:          sid,
		Direction:          dir,
		AccountID:          r.AccountID,
		ControllerID:       ctrl,
		ControllerPlatform: strings.TrimSpace(r.ControllerPlatform),
		ControlledID:       controlled,
		ControlledPlatform: strings.TrimSpace(r.ControlledPlatform),
		ControlledHostname: strings.TrimSpace(r.ControlledHostname),
		LinkType:           link,
		StartedAt:          r.StartedAt,
		EndedAt:            r.EndedAt,
		DurationMs:         r.DurationMs,
		Result:             res,
		FailReason:         strings.TrimSpace(r.FailReason),
		LocalIPMasked:      MaskIP(r.LocalIP),
		RemoteIPMasked:     MaskIP(r.RemoteIP),
		ReporterDeviceID:   strings.TrimSpace(r.DeviceID),
	}, nil
}

// LoginReportItem 是客户端上报的单条登录留痕（PRD FR-11-6）。
type LoginReportItem struct {
	Ts          int64  `json:"ts"`
	AccountID   *int64 `json:"account_id,omitempty"`
	AccountName string `json:"account_name,omitempty"`
	Action      string `json:"action"`
	Method      string `json:"method,omitempty"`
	Result      int    `json:"result"`
	FailReason  string `json:"fail_reason,omitempty"`
	APIServer   string `json:"api_server,omitempty"`
	DeviceID    string `json:"device_id"`
	MyID        string `json:"my_id,omitempty"`
	// IdemKey 由客户端生成（PRD §6.2：kind + account + ts 的哈希）；
	// 缺省时服务端按 (device_id, my_id, action, ts) 兜底计算，保证补传幂等。
	IdemKey string `json:"idem_key,omitempty"`
}

// Validate 校验登录上报并返回规范化对象。
func (r *LoginReportItem) Validate() (*LoginRecord, error) {
	var problems []error

	if r.Ts <= 0 {
		problems = append(problems, fmt.Errorf("ts 必须为正的毫秒时间戳"))
	}
	action := LoginAction(strings.TrimSpace(r.Action))
	if !action.Valid() {
		problems = append(problems, fmt.Errorf("action=%q 非法（login/logout/login_fail/token_refresh）", r.Action))
	}
	res := SessionResult(r.Result)
	if !res.Valid() {
		problems = append(problems, fmt.Errorf("result=%d 非法（0=成功 1=失败）", r.Result))
	}
	dev := strings.TrimSpace(r.DeviceID)
	if dev == "" {
		problems = append(problems, fmt.Errorf("device_id 不能为空"))
	} else if len(dev) > MaxDeviceIDLen {
		problems = append(problems, fmt.Errorf("device_id 超长"))
	}
	if !fitLen(r.AccountName, MaxAccountLen) {
		problems = append(problems, fmt.Errorf("account_name 超长"))
	}
	if !fitLen(r.FailReason, MaxReasonLen) {
		problems = append(problems, fmt.Errorf("fail_reason 超长"))
	}
	if !fitLen(r.APIServer, MaxAPIServer) {
		problems = append(problems, fmt.Errorf("api_server 超长"))
	}
	if !fitLen(r.MyID, MaxIDLen) {
		problems = append(problems, fmt.Errorf("my_id 超长"))
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("登录记录校验失败: %w", joinErrs(problems))
	}

	idem := strings.TrimSpace(r.IdemKey)
	if idem == "" {
		// 兜底幂等键：同一设备同一动作同一毫秒视为同一条，补传不会重复计入。
		idem = fmt.Sprintf("%s|%s|%s|%d", dev, strings.TrimSpace(r.MyID), action, r.Ts)
	} else if len(idem) > 128 {
		return nil, fmt.Errorf("登录记录校验失败: idem_key 超长")
	}

	return &LoginRecord{
		IdemKey:     idem,
		Ts:          r.Ts,
		AccountID:   r.AccountID,
		AccountName: MaskAccountName(strings.TrimSpace(r.AccountName)),
		Action:      action,
		Method:      strings.TrimSpace(r.Method),
		Result:      res,
		FailReason:  strings.TrimSpace(r.FailReason),
		APIServer:   strings.TrimSpace(r.APIServer),
		DeviceID:    dev,
		MyID:        strings.TrimSpace(r.MyID),
	}, nil
}

// SessionBatchRequest 是会话上报请求体。
//
// 同一端点同时服务"实时上报"（1 条）与"离线补传"（N 条），
// 客户端无需区分两种模式（FR-11-7）。
type SessionBatchRequest struct {
	Items []SessionReportItem `json:"items"`
}

// LoginBatchRequest 是登录记录上报请求体。
type LoginBatchRequest struct {
	Items []LoginReportItem `json:"items"`
}

// ItemStatus 描述单条上报的落库结果。
type ItemStatus string

// 单条处理结果取值。
const (
	// StatusCreated 新记录已入库。
	StatusCreated ItemStatus = "created"
	// StatusUpdated 同键记录已存在，本次为补传或修正，已合并更新。
	StatusUpdated ItemStatus = "updated"
	// StatusRejected 字段非法，该条被拒绝。
	StatusRejected ItemStatus = "rejected"
)

// ItemResult 是逐条处理结果；客户端据此决定是否将该条移出本地队列。
//
// 约定：status != rejected 即视为服务端已接收，客户端可安全出队。
type ItemResult struct {
	Index     int        `json:"index"`
	SessionID string     `json:"session_id,omitempty"`
	Direction *int       `json:"direction,omitempty"`
	IdemKey   string     `json:"idem_key,omitempty"`
	Status    ItemStatus `json:"status"`
	Error     string     `json:"error,omitempty"`
}

// ReportSummary 汇总本次请求的处理计数。
type ReportSummary struct {
	Created  int `json:"created"`
	Updated  int `json:"updated"`
	Rejected int `json:"rejected"`
}

// BatchResponse 是上报端点的统一响应。
type BatchResponse struct {
	Results []ItemResult  `json:"results"`
	Summary ReportSummary `json:"summary"`
}

// ---- 账号与令牌 ----

// LoginRequest 是控制台账号登录请求。
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// TOTPCode 是双重验证码（6 位数字）。仅当账号已开启 2FA 时必填：
	// 缺失时服务端返回 401 error=2fa_required，客户端据此弹出验证码输入框。
	TOTPCode string `json:"totp_code,omitempty"`
	// DeviceID / MyID 用于把登录动作与设备关联（FR-11-6）。
	DeviceID string `json:"device_id,omitempty"`
	MyID     string `json:"my_id,omitempty"`
}

// Validate 做基本形状校验；凭据正确性由认证层判断。
func (r *LoginRequest) Validate() error {
	var problems []error
	if strings.TrimSpace(r.Username) == "" {
		problems = append(problems, fmt.Errorf("username 不能为空"))
	} else if len(r.Username) > MaxAccountLen {
		problems = append(problems, fmt.Errorf("username 超长"))
	}
	if r.Password == "" {
		problems = append(problems, fmt.Errorf("password 不能为空"))
	}
	if !fitLen(r.DeviceID, MaxDeviceIDLen) {
		problems = append(problems, fmt.Errorf("device_id 超长"))
	}
	if len(problems) > 0 {
		return joinErrs(problems)
	}
	return nil
}

// ---- 自助注册（FR-11-5 的入口侧能力，受 RDLINK_CONSOLE_ALLOW_SELF_REGISTER 门控）----

// 用户名与展示名的长度约束。
const (
	// MinUsernameLen 是自助注册用户名的最小长度（管理员创建不受此限，
	// 以保持向后兼容既有账号口径）。
	MinUsernameLen = 3
	// MaxDisplayNameLen 是展示名的最大字符数（rune）。
	MaxDisplayNameLen = 64
	// MinPasswordLen 是口令的最小字符数（rune），与服务层保持一致。
	MinPasswordLen = 12
	// MaxPasswordLen 是口令的最大字符数；bcrypt 只取前 72 字节，
	// 超长口令的尾部会被静默截断，因此在上限处直接拒绝。
	MaxPasswordLen = 72
)

// RegisterRequest 是自助注册请求。
//
// 仅当控制台开启 RDLINK_CONSOLE_ALLOW_SELF_REGISTER 时可用；
// 注册成功的账号角色恒为 user，管理员只能由管理员创建。
type RegisterRequest struct {
	Username string `json:"username"`
	// DisplayName 可选展示名。
	DisplayName string `json:"display_name,omitempty"`
	Password    string `json:"password"`
	// DeviceID / MyID 与登录口径一致，用于把注册动作与设备关联留痕。
	DeviceID string `json:"device_id,omitempty"`
	MyID     string `json:"my_id,omitempty"`
}

// Validate 校验注册字段。
//
// 用户名比登录更严格：注册入口面向公网/内网所有人，必须在格式上挡住
// 控制字符、空白与超长输入；密码策略与服务端创建账号保持同一强度。
func (r *RegisterRequest) Validate() error {
	var problems []error

	name := r.Username
	n := utf8.RuneCountInString(name)
	switch {
	case n == 0:
		problems = append(problems, fmt.Errorf("username 不能为空"))
	case n < MinUsernameLen:
		problems = append(problems, fmt.Errorf("username 至少需要 %d 个字符", MinUsernameLen))
	case n > MaxAccountLen:
		problems = append(problems, fmt.Errorf("username 超长（最多 %d 个字符）", MaxAccountLen))
	case !isValidUsername(name):
		problems = append(problems, fmt.Errorf("username 含非法字符（仅允许字母、数字、_ . @ -）"))
	}

	if !fitLen(r.DisplayName, MaxDisplayNameLen) {
		problems = append(problems, fmt.Errorf("display_name 超长（最多 %d 个字符）", MaxDisplayNameLen))
	}

	pw := utf8.RuneCountInString(r.Password)
	switch {
	case pw == 0:
		problems = append(problems, fmt.Errorf("password 不能为空"))
	case pw < MinPasswordLen:
		problems = append(problems, fmt.Errorf("password 至少需要 %d 个字符", MinPasswordLen))
	case pw > MaxPasswordLen:
		problems = append(problems, fmt.Errorf("password 过长（最多 %d 个字符）", MaxPasswordLen))
	}

	if !fitLen(r.DeviceID, MaxDeviceIDLen) {
		problems = append(problems, fmt.Errorf("device_id 超长"))
	}
	if !fitLen(r.MyID, MaxDeviceIDLen) {
		problems = append(problems, fmt.Errorf("my_id 超长"))
	}

	if len(problems) > 0 {
		return joinErrs(problems)
	}
	return nil
}

// isValidUsername 判断用户名是否只含安全字符。
//
// 允许字母、数字与 _ . @ -（@ 用于邮箱形态的用户名）；
// 显式排除空白与控制字符，避免留痕展示与 CSV 导出出现畸形列。
func isValidUsername(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_' || c == '.' || c == '@' || c == '-':
		default:
			return false
		}
	}
	return true
}

// LoginResponse 是登录成功响应。
//
// 令牌只在此处返回一次；服务端不落盘明文令牌，仅以 jti 记录吊销。
type LoginResponse struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
	TokenType string `json:"token_type"`
	Account   struct {
		ID          int64  `json:"id"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name,omitempty"`
		Role        string `json:"role"`
		// TOTPEnabled 让客户端登录后立即知道是否已开启双重验证，
		// 不必再请求 /me（换设备登录时本地缓存为空，这个字段是唯一来源）。
		TOTPEnabled bool `json:"totp_enabled"`
	} `json:"account"`
}

// TOTPSetupResponse 是开启双重验证第一步的响应：
// 服务端生成密钥（落库但未启用），客户端展示给用户录入验证器。
// secret 与 otpauth_uri 只在此处返回一次，之后无法再次读取。
type TOTPSetupResponse struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
}

// TOTPEnableRequest 是确认开启双重验证的请求体：回填验证器当前验证码。
type TOTPEnableRequest struct {
	Code string `json:"code"`
}

// TOTPDisableRequest 是关闭双重验证的请求体：要求口令确认本人操作。
type TOTPDisableRequest struct {
	Password string `json:"password"`
}

// SessionListResponse 是会话检索响应。
type SessionListResponse struct {
	Total  int64           `json:"total"`
	Limit  int             `json:"limit"`
	Offset int             `json:"offset"`
	Items  []SessionRecord `json:"items"`
}

// LoginListResponse 是登录记录检索响应。
type LoginListResponse struct {
	Total  int64         `json:"total"`
	Limit  int           `json:"limit"`
	Offset int           `json:"offset"`
	Items  []LoginRecord `json:"items"`
}

// ErrorResponse 是统一错误响应体。
//
// Detail 一律为脱敏后的可读信息，禁止回传内部错误栈或敏感配置（PRD §4.4）。
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

// ---- 工具函数 ----

// isSafeToken 限制标识符字符集，避免把控制字符或注入片段带进存储与导出文件。
func isSafeToken(s string) bool {
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z',
			c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9',
			c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// fitLen 报告字符串是否在给定字节上限内（按 UTF-8 字符数校验更友好，这里取两者较小约束）。
func fitLen(s string, maxBytes int) bool {
	return len(s) <= maxBytes && utf8.ValidString(s)
}

// MaskIP 按 PRD FR-11-4 对 IP 打码：IPv4 保留前两段，IPv6 保留前两组。
//
// 输入为空、已打码或无法解析时原样返回，保证重复调用幂等。
func MaskIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return fmt.Sprintf("%d.%d.*.*", v4[0], v4[1])
		}
		parts := strings.Split(ip.String(), ":")
		if len(parts) >= 2 {
			return parts[0] + ":" + parts[1] + "::*"
		}
		return "*"
	}
	// 已经是打码形式（含 *）则不动。
	if strings.Contains(s, "*") {
		return s
	}
	// 非 IP（可能是主机名或含端口），保守处理：只保留首段。
	if i := strings.LastIndex(s, "."); i > 0 {
		return s[:i] + ".*"
	}
	return "*"
}

// MaskAccountName 对登录名做展示级打码，如 alice@example.com -> a***@example.com。
//
// 目的：留痕可检索但不过度暴露个人标识（PRD R-13 最小必要字段）。
func MaskAccountName(name string) string {
	s := strings.TrimSpace(name)
	if s == "" {
		return ""
	}
	at := strings.IndexByte(s, '@')
	if at <= 0 {
		// 非邮箱：仅保留首字符。
		r := []rune(s)
		if len(r) <= 1 {
			return "*"
		}
		return string(r[0]) + "***"
	}
	local, domain := s[:at], s[at:]
	switch {
	case len(local) <= 1:
		return "*" + domain
	case len(local) == 2:
		return local[:1] + "*" + domain
	default:
		return local[:1] + "***" + domain
	}
}

// joinErrs 把多个校验错误合并为一个，便于逐条返回可读原因。
func joinErrs(errs []error) error {
	if len(errs) == 1 {
		return errs[0]
	}
	msgs := make([]string, 0, len(errs))
	for _, e := range errs {
		msgs = append(msgs, e.Error())
	}
	return fmt.Errorf("%s", strings.Join(msgs, "; "))
}
