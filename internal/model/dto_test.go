package model_test

import (
	"strings"
	"testing"

	"github.com/heyoutu-git/rdlink-console/internal/model"
)

func TestMaskIP(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"IPv4 保留前两段", "112.17.241.177", "112.17.*.*"},
		{"内网 IPv4", "192.168.124.5", "192.168.*.*"},
		{"IPv6 保留前两组", "2001:db8:85a3::8a2e:370:7334", "2001:db8::*"},
		{"已打码不重复处理", "112.17.*.*", "112.17.*.*"},
		{"空串原样", "", ""},
		{"主机名仅保留首段", "host.example.com", "host.example.*"},
		{"纯主机名", "localhost", "*"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := model.MaskIP(tc.in); got != tc.want {
				t.Errorf("MaskIP(%q) = %q, 期望 %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestMaskIP_Idempotent(t *testing.T) {
	// 打码必须幂等：服务端会对已打码值再兜底打码一次。
	for _, in := range []string{"112.17.241.177", "192.168.124.5", "2001:db8::1"} {
		once := model.MaskIP(in)
		twice := model.MaskIP(once)
		if once != twice {
			t.Errorf("MaskIP 非幂等：%q -> %q -> %q", in, once, twice)
		}
	}
}

func TestMaskAccountName(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"alice@example.com", "a***@example.com"},
		{"ab@x.com", "a*@x.com"},
		{"a@x.com", "*@x.com"},
		{"admin", "a***"},
		{"", ""},
		{"x", "*"},
	}
	for _, tc := range tests {
		if got := model.MaskAccountName(tc.in); got != tc.want {
			t.Errorf("MaskAccountName(%q) = %q, 期望 %q", tc.in, got, tc.want)
		}
	}
}

// validSession 返回一条字段齐全的合法上报项，供各用例按需改写。
func validSession() model.SessionReportItem {
	return model.SessionReportItem{
		SessionID:          "sess-0001",
		Direction:          0,
		ControllerID:       "1262893008",
		ControllerPlatform: "android",
		ControlledID:       "306503597",
		ControlledPlatform: "windows",
		ControlledHostname: "DESKTOP-TEST",
		LinkType:           1,
		StartedAt:          1758300000000,
		Result:             0,
		DeviceID:           "dev-1",
	}
}

func TestSessionReportItem_Validate_OK(t *testing.T) {
	item := validSession()
	ended := int64(1758300060000)
	dur := int64(60000)
	item.EndedAt = &ended
	item.DurationMs = &dur

	rec, err := item.Validate()
	if err != nil {
		t.Fatalf("合法上报被拒绝: %v", err)
	}
	if rec.SessionID != "sess-0001" || rec.Direction != model.DirectionOutbound {
		t.Errorf("解析结果不符合预期: %+v", rec)
	}
}

func TestSessionReportItem_Validate_Rejects(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*model.SessionReportItem)
		wantSub string
	}{
		{"缺少 session_id", func(s *model.SessionReportItem) { s.SessionID = "" }, "session_id"},
		{"session_id 含非法字符", func(s *model.SessionReportItem) { s.SessionID = "sess 0001!" }, "非法字符"},
		{"direction 非法", func(s *model.SessionReportItem) { s.Direction = 9 }, "direction"},
		{"缺少 controller_id", func(s *model.SessionReportItem) { s.ControllerID = "" }, "controller_id"},
		{"缺少 controlled_id", func(s *model.SessionReportItem) { s.ControlledID = "" }, "controlled_id"},
		{"started_at 非正", func(s *model.SessionReportItem) { s.StartedAt = 0 }, "started_at"},
		{"result 非法", func(s *model.SessionReportItem) { s.Result = 7 }, "result"},
		{"link_type 非法", func(s *model.SessionReportItem) { s.LinkType = 5 }, "link_type"},
		{"fail_reason 超长", func(s *model.SessionReportItem) { s.FailReason = strings.Repeat("x", 600) }, "fail_reason"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			item := validSession()
			tc.mutate(&item)
			if _, err := item.Validate(); err == nil {
				t.Fatalf("非法上报未被拒绝")
			} else if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("错误信息未包含 %q，实际: %v", tc.wantSub, err)
			}
		})
	}
}

func TestSessionReportItem_Validate_EndedBeforeStarted(t *testing.T) {
	item := validSession()
	ended := item.StartedAt - 1
	item.EndedAt = &ended
	if _, err := item.Validate(); err == nil {
		t.Fatal("ended_at 早于 started_at 应被拒绝")
	}
}

func TestSessionReportItem_Validate_MasksIP(t *testing.T) {
	item := validSession()
	item.LocalIP = "112.17.241.177"
	item.RemoteIP = "39.170.25.165"

	rec, err := item.Validate()
	if err != nil {
		t.Fatalf("合法上报被拒绝: %v", err)
	}
	if strings.Contains(rec.LocalIPMasked, "241") || strings.Contains(rec.RemoteIPMasked, "25.165") {
		t.Errorf("IP 未被打码: local=%q remote=%q", rec.LocalIPMasked, rec.RemoteIPMasked)
	}
}

func TestLoginReportItem_Validate_FallbackIdemKey(t *testing.T) {
	item := model.LoginReportItem{
		Ts:       1758300000000,
		Action:   "login",
		Result:   0,
		DeviceID: "dev-1",
		MyID:     "1262893008",
	}
	rec, err := item.Validate()
	if err != nil {
		t.Fatalf("合法登录上报被拒绝: %v", err)
	}
	if rec.IdemKey == "" {
		t.Fatal("缺省 idem_key 时应自动生成兜底幂等键")
	}
	// 相同输入必须产生相同幂等键，否则补传会重复计数。
	rec2, err := item.Validate()
	if err != nil {
		t.Fatalf("第二次校验失败: %v", err)
	}
	if rec2.IdemKey != rec.IdemKey {
		t.Errorf("兜底幂等键不稳定: %q vs %q", rec.IdemKey, rec2.IdemKey)
	}
}

func TestLoginReportItem_Validate_RejectsBadAction(t *testing.T) {
	item := model.LoginReportItem{Ts: 1, Action: "delete", Result: 0, DeviceID: "dev-1"}
	if _, err := item.Validate(); err == nil {
		t.Fatal("非法 action 应被拒绝")
	}
}

func TestEnumStrings(t *testing.T) {
	if model.DirectionOutbound.String() != "outbound" || model.DirectionInbound.String() != "inbound" {
		t.Error("Direction 文本值不符合约定")
	}
	if model.LinkDirect.String() != "direct" || model.LinkRelay.String() != "relay" || model.LinkUnknown.String() != "unknown" {
		t.Error("LinkType 文本值不符合约定")
	}
	if model.ResultSuccess.String() != "success" || model.ResultFailure.String() != "failure" || model.ResultInterrupted.String() != "interrupted" {
		t.Error("SessionResult 文本值不符合约定")
	}
}

func TestSessionStats_AvgDuration(t *testing.T) {
	empty := model.SessionStats{}
	if empty.AvgDurationMs() != 0 {
		t.Error("无记录时平均时长应为 0")
	}
	st := model.SessionStats{Total: 2, TotalDurMs: 1000}
	if st.AvgDurationMs() != 500 {
		t.Errorf("平均时长计算错误: %d", st.AvgDurationMs())
	}
}
