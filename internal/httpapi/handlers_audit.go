package httpapi

import (
	"net/http"

	"github.com/heyoutu-git/rdlink-console/internal/model"
)

// reportSessions 接收会话留痕上报（FR-11-7）。
//
// 语义约定（与 PRD 一致，客户端据此实现出队逻辑）：
//   - HTTP 200 且该条 status != "rejected" → 服务端已接收，客户端可移出本地队列；
//   - HTTP 200 但该条 status == "rejected" → 该条数据有问题，需人工介入，不应无限重试；
//   - HTTP 4xx/5xx → 整体请求未被接受，本地队列保留并在下次启动重试。
func (h *handler) reportSessions(w http.ResponseWriter, r *http.Request) {
	var req model.SessionBatchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, h.log, http.StatusBadRequest, "invalid_body", "请求体不是合法 JSON 或字段名不符合契约")
		return
	}
	resp, err := h.svc.Audit().ReportSessions(r.Context(), req.Items, requestMeta(r, h.resolver))
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, resp)
}

// reportLogins 接收登录留痕上报（FR-11-6）。
func (h *handler) reportLogins(w http.ResponseWriter, r *http.Request) {
	var req model.LoginBatchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, h.log, http.StatusBadRequest, "invalid_body", "请求体不是合法 JSON 或字段名不符合契约")
		return
	}
	resp, err := h.svc.Audit().ReportLogins(r.Context(), req.Items, requestMeta(r, h.resolver))
	if err != nil {
		failFromError(w, r, h.log, err)
		return
	}
	writeJSON(w, h.log, http.StatusOK, resp)
}
