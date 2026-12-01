package service

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/heyoutu-git/rdlink-console/internal/model"
)

// queryService 是 QueryService 的默认实现。
type queryService struct{ base }

// queryService 实现 QueryService 接口（编译期断言）。
var _ QueryService = (*queryService)(nil)

// exportMaxRows 是单次导出的行数上限，防止一次性拉爆内存。
const exportMaxRows = 50000

// Sessions 检索会话留痕（FR-11-9）。
func (s *queryService) Sessions(ctx context.Context, q model.SessionQuery) (*model.SessionListResponse, error) {
	total, err := s.store().CountSessions(ctx, q)
	if err != nil {
		return nil, err
	}
	items, err := s.store().ListSessions(ctx, q)
	if err != nil {
		return nil, err
	}
	limit, offset := normalizeQueryPage(q.Limit, q.Offset)
	return &model.SessionListResponse{Total: total, Limit: limit, Offset: offset, Items: items}, nil
}

// Logins 检索登录留痕。
func (s *queryService) Logins(ctx context.Context, q model.LoginQuery) (*model.LoginListResponse, error) {
	total, err := s.store().CountLogins(ctx, q)
	if err != nil {
		return nil, err
	}
	items, err := s.store().ListLogins(ctx, q)
	if err != nil {
		return nil, err
	}
	limit, offset := normalizeQueryPage(q.Limit, q.Offset)
	return &model.LoginListResponse{Total: total, Limit: limit, Offset: offset, Items: items}, nil
}

// Stats 汇总会话统计。
func (s *queryService) Stats(ctx context.Context, q model.SessionQuery) (model.SessionStats, error) {
	return s.store().SessionStats(ctx, q)
}

// Devices 列出设备画像。
func (s *queryService) Devices(ctx context.Context, limit, offset int) ([]model.Device, int64, error) {
	return s.store().ListDevices(ctx, limit, offset)
}

// AuditEvents 列出服务端审计事件。
func (s *queryService) AuditEvents(ctx context.Context, limit, offset int) ([]model.AuditEvent, error) {
	return s.store().ListAuditEvents(ctx, limit, offset)
}

// ExportSessions 导出会话留痕为 CSV 或 JSON（FR-11-4 / FR-11-9）。
//
// 脱敏保证：导出内容不含口令、服务器 Key、访问令牌（这些数据在服务端根本不存在）；
// IP 字段已是打码值；CSV 额外做公式注入防护。
func (s *queryService) ExportSessions(ctx context.Context, q model.SessionQuery, format ExportFormat) (*ExportResult, error) {
	if !format.Valid() {
		return nil, fmt.Errorf("service: 不支持的导出格式 %q", format)
	}
	items, err := s.store().ListSessions(ctx, clampExportQuery(q))
	if err != nil {
		return nil, err
	}

	stamp := s.now().Format("20060102_150405")
	if format == FormatJSON {
		data, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("service: 序列化会话记录失败: %w", err)
		}
		return &ExportResult{
			Data:        append(data, '\n'),
			ContentType: "application/json; charset=utf-8",
			Filename:    fmt.Sprintf("rdlink-sessions-%s.json", stamp),
			RowCount:    len(items),
		}, nil
	}

	var buf bytes.Buffer
	// UTF-8 BOM：Excel 打开中文 CSV 不乱码。
	buf.WriteString("\ufeff")
	w := csv.NewWriter(&buf)
	header := []string{
		"session_id", "direction", "account_id",
		"controller_id", "controller_platform",
		"controlled_id", "controlled_platform", "controlled_hostname",
		"link_type", "started_at_ms", "started_at_iso",
		"ended_at_ms", "ended_at_iso", "duration_ms",
		"result", "fail_reason", "local_ip_masked", "remote_ip_masked",
		"reporter_device_id", "received_at_ms",
	}
	if err := w.Write(header); err != nil {
		return nil, fmt.Errorf("service: 写入 CSV 表头失败: %w", err)
	}
	for _, it := range items {
		row := []string{
			csvSafe(it.SessionID),
			it.Direction.String(),
			optInt64(it.AccountID),
			csvSafe(it.ControllerID),
			csvSafe(it.ControllerPlatform),
			csvSafe(it.ControlledID),
			csvSafe(it.ControlledPlatform),
			csvSafe(it.ControlledHostname),
			it.LinkType.String(),
			strconv.FormatInt(it.StartedAt, 10),
			msToISO(it.StartedAt),
			optInt64Ms(it.EndedAt),
			msToISOOpt(it.EndedAt),
			optInt64(it.DurationMs),
			it.Result.String(),
			csvSafe(it.FailReason),
			csvSafe(it.LocalIPMasked),
			csvSafe(it.RemoteIPMasked),
			csvSafe(it.ReporterDeviceID),
			strconv.FormatInt(it.ReceivedAt, 10),
		}
		if err := w.Write(row); err != nil {
			return nil, fmt.Errorf("service: 写入 CSV 行失败: %w", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("service: 刷新 CSV 失败: %w", err)
	}
	return &ExportResult{
		Data:        buf.Bytes(),
		ContentType: "text/csv; charset=utf-8",
		Filename:    fmt.Sprintf("rdlink-sessions-%s.csv", stamp),
		RowCount:    len(items),
	}, nil
}

// ExportLogins 导出登录留痕。
func (s *queryService) ExportLogins(ctx context.Context, q model.LoginQuery, format ExportFormat) (*ExportResult, error) {
	if !format.Valid() {
		return nil, fmt.Errorf("service: 不支持的导出格式 %q", format)
	}
	items, err := s.store().ListLogins(ctx, clampLoginExportQuery(q))
	if err != nil {
		return nil, err
	}

	stamp := s.now().Format("20060102_150405")
	if format == FormatJSON {
		data, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("service: 序列化登录记录失败: %w", err)
		}
		return &ExportResult{
			Data:        append(data, '\n'),
			ContentType: "application/json; charset=utf-8",
			Filename:    fmt.Sprintf("rdlink-logins-%s.json", stamp),
			RowCount:    len(items),
		}, nil
	}

	var buf bytes.Buffer
	buf.WriteString("\ufeff")
	w := csv.NewWriter(&buf)
	header := []string{
		"ts_ms", "ts_iso", "account_id", "account_name", "action", "method",
		"result", "fail_reason", "api_server", "device_id", "my_id", "source_ip_masked",
	}
	if err := w.Write(header); err != nil {
		return nil, fmt.Errorf("service: 写入 CSV 表头失败: %w", err)
	}
	for _, it := range items {
		row := []string{
			strconv.FormatInt(it.Ts, 10),
			msToISO(it.Ts),
			optInt64(it.AccountID),
			csvSafe(it.AccountName),
			string(it.Action),
			csvSafe(it.Method),
			it.Result.String(),
			csvSafe(it.FailReason),
			csvSafe(it.APIServer),
			csvSafe(it.DeviceID),
			csvSafe(it.MyID),
			csvSafe(it.SourceIPMasked),
		}
		if err := w.Write(row); err != nil {
			return nil, fmt.Errorf("service: 写入 CSV 行失败: %w", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("service: 刷新 CSV 失败: %w", err)
	}
	return &ExportResult{
		Data:        buf.Bytes(),
		ContentType: "text/csv; charset=utf-8",
		Filename:    fmt.Sprintf("rdlink-logins-%s.csv", stamp),
		RowCount:    len(items),
	}, nil
}

// ---- 小工具 ----

// normalizeQueryPage 返回用于响应的分页信息（与实际生效值一致）。
func normalizeQueryPage(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// clampExportQuery 把导出查询收敛到安全范围。
func clampExportQuery(q model.SessionQuery) model.SessionQuery {
	q.Limit = exportMaxRows
	q.Offset = 0
	return q
}

// clampLoginExportQuery 同上，作用于登录查询。
func clampLoginExportQuery(q model.LoginQuery) model.LoginQuery {
	q.Limit = exportMaxRows
	q.Offset = 0
	return q
}

// csvSafe 防 CSV 公式注入：以 = + - @ 或制表符/回车开头的字段加单引号前缀。
//
// 审计字段（主机名、失败原因）可能间接来自被控端，属不可信输入。
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	default:
		return s
	}
}

// msToISO 把毫秒时间戳格式化为本地时区的 ISO-8601 字符串。
func msToISO(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).Local().Format("2006-01-02T15:04:05.000-07:00")
}

// msToISOOpt 处理可空时间戳。
func msToISOOpt(ms *int64) string {
	if ms == nil {
		return ""
	}
	return msToISO(*ms)
}

// optInt64 把可空整数渲染为字符串，nil 输出空串。
func optInt64(v *int64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatInt(*v, 10)
}

// optInt64Ms 同 optInt64，语义为毫秒时间戳（保留以便阅读时区分用途）。
func optInt64Ms(v *int64) string { return optInt64(v) }
