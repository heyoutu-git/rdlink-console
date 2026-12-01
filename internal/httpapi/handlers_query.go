package httpapi

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/heyoutu-git/rdlink-console/internal/service"
)

// listSessions 检索会话留痕（FR-11-9）。
func (h *handler) listSessions(w http.ResponseWriter, r *http.Request) {
	q, ok := parseSessionQuery(r)
	if !ok {
		writeError(w, h.log, http.StatusBadRequest, "invalid_query", "查询参数非法（时间与分页需为非负整数，枚举值需在取值范围内）")
		return
	}
	resp, err := h.svc.Query().Sessions(r.Context(), q)
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, resp)
}

// sessionStats 返回会话统计概览。
func (h *handler) sessionStats(w http.ResponseWriter, r *http.Request) {
	q, ok := parseSessionQuery(r)
	if !ok {
		writeError(w, h.log, http.StatusBadRequest, "invalid_query", "查询参数非法")
		return
	}
	// 统计不看分页。
	q.Limit, q.Offset = 0, 0

	st, err := h.svc.Query().Stats(r.Context(), q)
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, map[string]any{
		"total":             st.Total,
		"success":           st.Success,
		"failure":           st.Failure,
		"interrupted":       st.Interrupted,
		"direct":            st.DirectCount,
		"relay":             st.RelayCount,
		"total_duration_ms": st.TotalDurMs,
		"avg_duration_ms":   st.AvgDurationMs(),
	})
}

// exportSessions 导出会话留痕（FR-11-4）。
func (h *handler) exportSessions(w http.ResponseWriter, r *http.Request) {
	q, ok := parseSessionQuery(r)
	if !ok {
		writeError(w, h.log, http.StatusBadRequest, "invalid_query", "查询参数非法")
		return
	}
	format := parseExportFormat(r)
	if !format.Valid() {
		writeError(w, h.log, http.StatusBadRequest, "invalid_format", "format 仅支持 csv 或 json")
		return
	}
	res, err := h.svc.Query().ExportSessions(r.Context(), q, format)
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeExport(w, h.log, res)
}

// listLogins 检索登录留痕。
func (h *handler) listLogins(w http.ResponseWriter, r *http.Request) {
	q, ok := parseLoginQuery(r)
	if !ok {
		writeError(w, h.log, http.StatusBadRequest, "invalid_query", "查询参数非法（action 取值 login/logout/login_fail/token_refresh）")
		return
	}
	resp, err := h.svc.Query().Logins(r.Context(), q)
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, resp)
}

// exportLogins 导出登录留痕。
func (h *handler) exportLogins(w http.ResponseWriter, r *http.Request) {
	q, ok := parseLoginQuery(r)
	if !ok {
		writeError(w, h.log, http.StatusBadRequest, "invalid_query", "查询参数非法")
		return
	}
	format := parseExportFormat(r)
	if !format.Valid() {
		writeError(w, h.log, http.StatusBadRequest, "invalid_format", "format 仅支持 csv 或 json")
		return
	}
	res, err := h.svc.Query().ExportLogins(r.Context(), q, format)
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeExport(w, h.log, res)
}

// listDevices 返回设备画像列表。
func (h *handler) listDevices(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := parsePaging(r.URL.Query().Get("limit"), r.URL.Query().Get("offset"))
	if !ok {
		writeError(w, h.log, http.StatusBadRequest, "invalid_query", "分页参数非法")
		return
	}
	items, total, err := h.svc.Query().Devices(r.Context(), limit, offset)
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, map[string]any{
		"total":  total,
		"limit":  limit,
		"offset": offset,
		"items":  items,
	})
}

// listAuditEvents 返回服务端审计事件（仅管理员）。
func (h *handler) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := parsePaging(r.URL.Query().Get("limit"), r.URL.Query().Get("offset"))
	if !ok {
		writeError(w, h.log, http.StatusBadRequest, "invalid_query", "分页参数非法")
		return
	}
	items, err := h.svc.Query().AuditEvents(r.Context(), limit, offset)
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, map[string]any{
		"limit":  limit,
		"offset": offset,
		"items":  items,
	})
}

// parseExportFormat 解析导出格式，缺省为 csv。
func parseExportFormat(r *http.Request) service.ExportFormat {
	v := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	switch service.ExportFormat(v) {
	case service.FormatJSON:
		return service.FormatJSON
	case service.FormatCSV:
		return service.FormatCSV
	case "":
		return service.FormatCSV
	default:
		return service.ExportFormat(v)
	}
}

// writeExport 输出导出文件，并设置下载用的响应头。
//
// Content-Disposition 的 filename 只含 ASCII 字符（rdlink-sessions-<stamp>.csv），
// 因此无需额外的 RFC 5987 编码处理。
func writeExport(w http.ResponseWriter, log interface {
	Error(string, ...any)
}, res *service.ExportResult) {
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", res.Filename))
	w.Header().Set("X-Row-Count", strconv.Itoa(res.RowCount))
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(res.Data); err != nil {
		log.Error("写出导出文件失败", "err", err)
	}
}
