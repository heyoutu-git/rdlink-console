package service_test

import (
	"context"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/heyoutu-git/rdlink-console/internal/model"
	"github.com/heyoutu-git/rdlink-console/internal/service"
)

// sessionCSVHeader 与 query.go 中 ExportSessions 的表头逐字对应。
//
// 测试里独立写一份是刻意的：实现改了列顺序或列数时，这里必须同步改，
// 否则「少测一列」会静默发生。
var sessionCSVHeader = []string{
	"session_id", "direction", "account_id",
	"controller_id", "controller_platform",
	"controlled_id", "controlled_platform", "controlled_hostname",
	"link_type", "started_at_ms", "started_at_iso",
	"ended_at_ms", "ended_at_iso", "duration_ms",
	"result", "fail_reason", "local_ip_masked", "remote_ip_masked",
	"reporter_device_id", "received_at_ms",
}

// loginCSVHeader 与 query.go 中 ExportLogins 的表头逐字对应。
var loginCSVHeader = []string{
	"ts_ms", "ts_iso", "account_id", "account_name", "action", "method",
	"result", "fail_reason", "api_server", "device_id", "my_id", "source_ip_masked",
}

// parseCSV 剥掉 BOM 后用标准解析器反解，模拟 Excel / 下游解析器看到的内容。
//
// FieldsPerRecord = -1 是刻意的：不让解析器在列数不一致时直接报错，
// 这样断言失败时能打印出「几个字段、行内容是什么」这类可诊断信息。
func parseCSV(t *testing.T, data []byte) [][]string {
	t.Helper()
	body := strings.TrimPrefix(string(data), "\ufeff")
	r := csv.NewReader(strings.NewReader(body))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatalf("导出的 CSV 无法被标准解析器解析: %v\n原始内容:\n%s", err, body)
	}
	return rows
}

// columnIndex 返回表头中某列的下标。
func columnIndex(t *testing.T, header []string, name string) int {
	t.Helper()
	for i, h := range header {
		if h == name {
			return i
		}
	}
	t.Fatalf("表头中找不到列 %q", name)
	return -1
}

// assertRowArity 断言数据行列数与表头一致 —— 这就是「破列」的直接判据。
//
// 为什么这是最关键的一条：CSV 破列不会报任何错，只会让打开文件的人在 Excel 里
// 看到整行错位。只有「列数相等」这件事能把它拦住。
func assertRowArity(t *testing.T, header, row []string, what string) {
	t.Helper()
	if len(row) != len(header) {
		t.Fatalf("%s 字段数 %d != 表头字段数 %d —— CSV 破列\n行内容: %q",
			what, len(row), len(header), row)
	}
}

// assertHeaderMatches 逐字比对表头，锁住列顺序。
func assertHeaderMatches(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("表头列数 %d，期望 %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("表头第 %d 列 = %q，期望 %q（列顺序被改动？）", i, got[i], want[i])
		}
	}
}

// TestExportSessions_CSVRoundTrip 端到端验证会话导出的 CSV 结构正确性。
//
// 背景（这是本测试存在的理由）：
//   - 服务端 ExportSessions 用 encoding/csv 的 Writer 输出，RFC 4180 转义由标准库保证；
//   - 鸿蒙客户端是 rows.join(",") 手工拼接（AuditServiceImpl），转义责任在 csvSafe；
//   - 两条路径的转义责任完全不同，所以服务端这条要**证明**出来，
//     防止将来有人把 csv.Writer 换成手工拼接而不自知。
//
// 两条判据缺一不可：
//  1. 数据行字段数 == 表头字段数（结构没破）
//  2. 含逗号/引号/换行的自由文本字段往返后逐字相等（内容没丢没变）
func TestExportSessions_CSVRoundTrip(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	// 自由文本字段里塞入 CSV 三件套。这些字符确实能落库：
	// SessionReportItem.Validate 对 fail_reason / controlled_hostname 只做长度校验。
	const nastyReason = "握手超时, 远端返回 \"REFUSED\"\n第二行"
	const nastyHostname = "DESKTOP,INC\"A\""

	item := sampleSession("sess-csv-roundtrip")
	item.Result = 1
	item.FailReason = nastyReason
	item.ControlledHostname = nastyHostname
	item.LocalIP = "192.0.2.10"
	item.RemoteIP = "198.51.100.5"

	resp, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{item}, meta())
	if err != nil {
		t.Fatalf("上报会话失败: %v", err)
	}
	// 先确认记录真的入库，否则后面的导出断言会「因为导出为空」而以错误的方式通过。
	if len(resp.Results) != 1 || resp.Summary.Rejected != 0 {
		t.Fatalf("上报未被接受: summary=%+v results=%+v", resp.Summary, resp.Results)
	}
	if got := resp.Results[0].Status; got == model.StatusRejected {
		t.Fatalf("记录被拒: %s", resp.Results[0].Error)
	}

	out, err := e.svc.Query().ExportSessions(ctx, model.SessionQuery{}, service.FormatCSV)
	if err != nil {
		t.Fatalf("导出会话失败: %v", err)
	}
	if ct := string(out.ContentType); !strings.Contains(ct, "text/csv") {
		t.Fatalf("Content-Type = %q，期望包含 text/csv", ct)
	}
	if !strings.HasPrefix(string(out.Data), "\ufeff") {
		t.Fatal("导出内容缺少 UTF-8 BOM，Excel 打开中文会乱码")
	}

	rows := parseCSV(t, out.Data)
	if len(rows) != 2 {
		t.Fatalf("导出应含 1 行表头 + 1 行数据，实际 %d 行", len(rows))
	}

	header := rows[0]
	assertHeaderMatches(t, header, sessionCSVHeader)
	assertRowArity(t, header, rows[1], "数据行")

	if got := rows[1][columnIndex(t, header, "fail_reason")]; got != nastyReason {
		t.Fatalf("fail_reason 往返不一致\n  得到 %q\n  期望 %q", got, nastyReason)
	}
	if got := rows[1][columnIndex(t, header, "controlled_hostname")]; got != nastyHostname {
		t.Fatalf("controlled_hostname 往返不一致\n  得到 %q\n  期望 %q", got, nastyHostname)
	}

	// 第三层：原始字节里应出现「整体加引号 + 内部引号翻倍」的字段，
	// 证明转义确实发生过，而不是碰巧字段里没有特殊字符。
	raw := string(out.Data)
	if !strings.Contains(raw, `"握手超时, 远端返回 ""REFUSED""`) {
		t.Fatalf("导出字节中未出现 RFC 4180 转义后的 fail_reason\n原始内容:\n%s", raw)
	}
	if !strings.Contains(raw, `"DESKTOP,INC""A"""`) {
		t.Fatalf("导出字节中未出现 RFC 4180 转义后的 controlled_hostname\n原始内容:\n%s", raw)
	}
}

// TestExportLogins_CSVRoundTrip 同上，覆盖登录留痕导出（12 列）。
func TestExportLogins_CSVRoundTrip(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	const nastyReason = "密码错误, 第 3 次 \"锁定\"\n下一行"
	const nastyAPIServer = "https://console.example.com:21114/rdlink,prod"

	item := model.LoginReportItem{
		Ts:         e.clock.ms,
		Action:     string(model.LoginActionLoginFail),
		Result:     1,
		FailReason: nastyReason,
		APIServer:  nastyAPIServer,
		DeviceID:   "dev-1",
		MyID:       "1262893008",
	}

	resp, err := e.svc.Audit().ReportLogins(ctx, []model.LoginReportItem{item}, meta())
	if err != nil {
		t.Fatalf("上报登录留痕失败: %v", err)
	}
	if len(resp.Results) != 1 || resp.Summary.Rejected != 0 {
		t.Fatalf("上报未被接受: summary=%+v results=%+v", resp.Summary, resp.Results)
	}

	out, err := e.svc.Query().ExportLogins(ctx, model.LoginQuery{}, service.FormatCSV)
	if err != nil {
		t.Fatalf("导出登录留痕失败: %v", err)
	}

	rows := parseCSV(t, out.Data)
	if len(rows) != 2 {
		t.Fatalf("导出应含 1 行表头 + 1 行数据，实际 %d 行", len(rows))
	}

	header := rows[0]
	assertHeaderMatches(t, header, loginCSVHeader)
	assertRowArity(t, header, rows[1], "数据行")

	if got := rows[1][columnIndex(t, header, "fail_reason")]; got != nastyReason {
		t.Fatalf("fail_reason 往返不一致\n  得到 %q\n  期望 %q", got, nastyReason)
	}
	if got := rows[1][columnIndex(t, header, "api_server")]; got != nastyAPIServer {
		t.Fatalf("api_server 往返不一致\n  得到 %q\n  期望 %q", got, nastyAPIServer)
	}

	raw := string(out.Data)
	if !strings.Contains(raw, `"密码错误, 第 3 次 ""锁定""`) {
		t.Fatalf("导出字节中未出现 RFC 4180 转义后的 fail_reason\n原始内容:\n%s", raw)
	}
}

// TestExportSessions_AllCSVFieldsNeutralizePayload 确认导出路径上**每一个**自由文本列
// 都确实过了一遍 csvSafe。
//
// 为什么不能只测一个字段：
//
//	单测（csvsafe_internal_test.go）只证明 csvSafe 这个函数本身对；而已有的
//	TestExportSessions_GuardsCSVInjection 只钉住 fail_reason 一列。
//	「函数是对的，但新加的一列忘了包 csvSafe」才是安全代码最常见的失效方式，
//	单字段测试对此完全没有察觉能力。这里把所有可承载载荷的列一次性铺满。
//
// 两个字段被刻意排除，理由写在这里以免后人误以为是漏测：
//   - session_id：上报时经 isSafeToken 校验，只允许字母数字与 - _ .，载体不存在；
//   - 时间/枚举列（started_at_ms、result、link_type 等）：由服务端格式化生成，
//     不来自请求体，无外部可控输入。
func TestExportSessions_AllCSVFieldsNeutralizePayload(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	const payload = `=cmd|'/c calc'!A1`
	// 带点的变体：MaskIP 对「非 IP 且含点」的输入会做保守打码 —— 保留最后一个点
	// 之前的部分再拼 ".*"，于是 `=cmd...A1.x` 会变成 `=cmd...A1.*`，**仍以 = 开头**。
	// 用这个变体才能验证「先打码、再 csvSafe」这条真实路径（用不带点的载荷时，
	// MaskIP 会直接返回 "*"，csvSafe 不再触发前缀，测不到东西）。
	const dottedPayload = `=cmd|'/c calc'!A1.x`

	item := sampleSession("sess-csv-allfields")
	item.Result = 1
	item.FailReason = payload
	item.ControllerID = payload
	item.ControllerPlatform = payload
	item.ControlledID = payload
	item.ControlledPlatform = payload
	item.ControlledHostname = payload
	item.DeviceID = payload
	item.LocalIP = dottedPayload
	item.RemoteIP = dottedPayload

	resp, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{item}, meta())
	if err != nil {
		t.Fatalf("上报会话失败: %v", err)
	}
	if resp.Summary.Rejected != 0 {
		t.Fatalf("夹具被校验拒绝，测试失去意义: %+v", resp.Results)
	}

	out, err := e.svc.Query().ExportSessions(ctx, model.SessionQuery{}, service.FormatCSV)
	if err != nil {
		t.Fatalf("导出会话失败: %v", err)
	}

	rows := parseCSV(t, out.Data)
	if len(rows) != 2 {
		t.Fatalf("导出应含 1 行表头 + 1 行数据，实际 %d 行", len(rows))
	}
	header, row := rows[0], rows[1]
	assertRowArity(t, header, row, "数据行")

	// 每个列名对应它期望承载的载荷（IP 列走的是打码后的形态）。
	expectations := map[string]string{
		"controller_id":       payload,
		"controller_platform": payload,
		"controlled_id":       payload,
		"controlled_platform": payload,
		"controlled_hostname": payload,
		"fail_reason":         payload,
		"reporter_device_id":  payload,
		"local_ip_masked":     `=cmd|'/c calc'!A1.*`,
		"remote_ip_masked":    `=cmd|'/c calc'!A1.*`,
	}

	for col, wantBody := range expectations {
		got := row[columnIndex(t, header, col)]
		if !strings.HasPrefix(got, "'") {
			t.Errorf("%s = %q，未加公式注入前缀单引号 —— 这一列可能漏接 csvSafe", col, got)
			continue
		}
		if got != "'"+wantBody {
			t.Errorf("%s = %q，期望 %q（原文被破坏）", col, got, "'"+wantBody)
		}
	}
}
