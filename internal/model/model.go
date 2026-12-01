// Package model 定义服务端的领域数据结构。
//
// 字段口径**严格对齐** PRD §6.2 的持久化表设计（唯一真源），两端不得各自命名（R-14）。
// 时间一律使用**毫秒时间戳 int64**，与客户端 RDB 保持一致，
// 避免在导出/对齐时因时区或精度差异产生漂移。
package model

import "fmt"

// Direction 表示记录方在该次会话中的视角。
type Direction int

const (
	// DirectionOutbound 出站：本机为控制端。
	DirectionOutbound Direction = 0
	// DirectionInbound 入站：本机为被控端。
	DirectionInbound Direction = 1
)

// String 返回便于导出与展示的文本值。
func (d Direction) String() string {
	switch d {
	case DirectionOutbound:
		return "outbound"
	case DirectionInbound:
		return "inbound"
	default:
		return "unknown"
	}
}

// Valid 报告取值是否在已知集合内。
func (d Direction) Valid() bool {
	return d == DirectionOutbound || d == DirectionInbound
}

// LinkType 表示会话实际使用的传输链路。
type LinkType int

const (
	// LinkUnknown 未知（连接建立前或上报方未回填）。
	LinkUnknown LinkType = 0
	// LinkDirect 直连（P2P 打洞成功）。
	LinkDirect LinkType = 1
	// LinkRelay 中继。
	LinkRelay LinkType = 2
)

// String 返回便于导出与展示的文本值。
func (l LinkType) String() string {
	switch l {
	case LinkDirect:
		return "direct"
	case LinkRelay:
		return "relay"
	default:
		return "unknown"
	}
}

// Valid 报告取值是否在已知集合内。
func (l LinkType) Valid() bool { return l >= LinkUnknown && l <= LinkRelay }

// SessionResult 表示会话终局。
type SessionResult int

const (
	// ResultSuccess 会话正常建立并结束。
	ResultSuccess SessionResult = 0
	// ResultFailure 会话未能建立。
	ResultFailure SessionResult = 1
	// ResultInterrupted 会话建立后被异常中断。
	ResultInterrupted SessionResult = 2
)

// String 返回便于导出与展示的文本值。
func (r SessionResult) String() string {
	switch r {
	case ResultSuccess:
		return "success"
	case ResultFailure:
		return "failure"
	case ResultInterrupted:
		return "interrupted"
	default:
		return "unknown"
	}
}

// Valid 报告取值是否在已知集合内。
func (r SessionResult) Valid() bool { return r >= ResultSuccess && r <= ResultInterrupted }

// LoginAction 表示登录记录的动作类型（对齐 PRD §6.2 login_record.action）。
type LoginAction string

// 登录动作取值。
const (
	LoginActionLogin        LoginAction = "login"
	LoginActionLogout       LoginAction = "logout"
	LoginActionLoginFail    LoginAction = "login_fail"
	LoginActionTokenRefresh LoginAction = "token_refresh"
)

// Valid 报告取值是否在已知集合内。
func (a LoginAction) Valid() bool {
	switch a {
	case LoginActionLogin, LoginActionLogout, LoginActionLoginFail, LoginActionTokenRefresh:
		return true
	default:
		return false
	}
}

// Account 是控制台账号。
//
// 注意：口令字段只存 bcrypt 哈希（PasswordHash），永不存在明文，
// 也永不参与日志与导出（PRD §6.8「账号访问令牌 / 口令」为高敏感级）。
type Account struct {
	ID           int64
	Username     string
	DisplayName  string
	PasswordHash string
	// Role 目前仅 "admin" / "user"。
	Role string
	// Disabled 为 true 时禁止登录（用于停用账号而不删除留痕关联）。
	Disabled bool
	// TOTPSecret 是 TOTP 双因素验证密钥（Base32 无填充）。
	// 空串 = 未绑定；绑定但未验证时 TOTPEnabled=false。
	// 高敏感字段：不进日志、不进导出、不回传给客户端（验证器绑定一次性展示除外）。
	TOTPSecret string
	// TOTPEnabled 为 true 时登录必须提供有效验证码。
	TOTPEnabled bool
	// LastLoginAt 为毫秒时间戳。
	LastLoginAt int64
	CreatedAt   int64
	UpdatedAt   int64
}

// IsAdmin 报告账号是否具备管理权限。
func (a Account) IsAdmin() bool { return a.Role == "admin" }

// SessionRecord 是一条会话留痕（PRD §6.2 session_record，双端同构）。
//
// 服务端视角下，同一次会话会收到**两条**记录：控制端上报的 direction=0、
// 被控端上报的 direction=1，二者共享同一个 SessionID 以便对齐（FR-11-8）。
// 因此主键不能只用 SessionID，必须是 (session_id, direction)。
type SessionRecord struct {
	SessionID          string        `json:"session_id"`
	Direction          Direction     `json:"direction"`
	AccountID          *int64        `json:"account_id,omitempty"`
	ControllerID       string        `json:"controller_id"`
	ControllerPlatform string        `json:"controller_platform"`
	ControlledID       string        `json:"controlled_id"`
	ControlledPlatform string        `json:"controlled_platform"`
	ControlledHostname string        `json:"controlled_hostname"`
	LinkType           LinkType      `json:"link_type"`
	StartedAt          int64         `json:"started_at"`
	EndedAt            *int64        `json:"ended_at,omitempty"`
	DurationMs         *int64        `json:"duration_ms,omitempty"`
	Result             SessionResult `json:"result"`
	FailReason         string        `json:"fail_reason"`
	LocalIPMasked      string        `json:"local_ip_masked"`
	RemoteIPMasked     string        `json:"remote_ip_masked"`

	// ---- 以下为服务端附加字段，不属于客户端上报口径 ----
	// ReporterDeviceID 是上报方设备标识（客户端 app.uuid）。
	ReporterDeviceID string `json:"reporter_device_id"`
	// ReceivedAt 是服务端入库时间（毫秒）。
	ReceivedAt int64 `json:"received_at"`
	// UpdatedAt 是最近一次同键更新（补传/修正）的时间。
	UpdatedAt int64 `json:"updated_at"`
}

// Key 返回该记录在存储层的唯一键描述。
func (s SessionRecord) Key() string {
	return fmt.Sprintf("%s/%s", s.SessionID, s.Direction)
}

// LoginRecord 是一条账号登录留痕（PRD §6.2 login_record）。
type LoginRecord struct {
	ID          int64         `json:"id"`
	IdemKey     string        `json:"idem_key"`
	Ts          int64         `json:"ts"`
	AccountID   *int64        `json:"account_id,omitempty"`
	AccountName string        `json:"account_name"`
	Action      LoginAction   `json:"action"`
	Method      string        `json:"method"`
	Result      SessionResult `json:"result"`
	FailReason  string        `json:"fail_reason"`
	APIServer   string        `json:"api_server"`
	DeviceID    string        `json:"device_id"`
	MyID        string        `json:"my_id"`

	// ---- 服务端附加字段 ----
	SourceIPMasked string `json:"source_ip_masked"`
	ReceivedAt     int64  `json:"received_at"`
}

// Device 是从上报中累积出来的设备画像，用于「按设备检索」与资产盘点。
//
// 它不承载任何凭据；仅保存展示所需的标识与最近活跃时间。
type Device struct {
	DeviceID    string `json:"device_id"`
	MyID        string `json:"my_id"`
	Platform    string `json:"platform"`
	Hostname    string `json:"hostname"`
	LastSeenAt  int64  `json:"last_seen_at"`
	FirstSeenAt int64  `json:"first_seen_at"`
	LastAccount *int64 `json:"last_account,omitempty"`
	RecordCount int64  `json:"record_count"`
}

// AuditEvent 是服务端自身的审计事件（账号创建、登录失败、令牌吊销等）。
type AuditEvent struct {
	ID        int64  `json:"id"`
	Ts        int64  `json:"ts"`
	Event     string `json:"event"`
	ActorID   *int64 `json:"actor_id,omitempty"`
	Subject   string `json:"subject"`
	SessionID string `json:"session_id"`
	Detail    string `json:"detail"`
	SourceIP  string `json:"source_ip"`
}

// SessionQuery 描述会话检索条件（FR-11-9）。
//
// 零值即"不限"。FromMs / ToMs 作用于 StartedAt。
type SessionQuery struct {
	AccountID    *int64
	ControllerID string
	ControlledID string
	SessionID    string
	Direction    *Direction
	Result       *SessionResult
	LinkType     *LinkType
	FromMs       *int64
	ToMs         *int64
	Limit        int
	Offset       int
}

// LoginQuery 描述登录记录检索条件。
type LoginQuery struct {
	AccountID *int64
	DeviceID  string
	Action    LoginAction
	Result    *SessionResult
	FromMs    *int64
	ToMs      *int64
	Limit     int
	Offset    int
}

// SessionStats 是聚合统计结果，用于控制台概览。
type SessionStats struct {
	Total       int64
	Success     int64
	Failure     int64
	Interrupted int64
	DirectCount int64
	RelayCount  int64
	TotalDurMs  int64
}

// AvgDurationMs 返回平均会话时长；无记录时返回 0。
func (s SessionStats) AvgDurationMs() int64 {
	if s.Total == 0 {
		return 0
	}
	return s.TotalDurMs / s.Total
}
