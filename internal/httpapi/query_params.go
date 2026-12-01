package httpapi

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/heyoutu-git/rdlink-console/internal/model"
	"github.com/heyoutu-git/rdlink-console/internal/service"
)

// parseSessionQuery 把 URL 查询参数解析为会话检索条件。
//
// 解析失败即返回 false，由调用方回复 400；不做静默兜底，
// 避免"参数写错了却查出一堆无关数据"的误导。
func parseSessionQuery(r *http.Request) (model.SessionQuery, bool) {
	q := r.URL.Query()
	out := model.SessionQuery{}

	if v := strings.TrimSpace(q.Get("account_id")); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return out, false
		}
		out.AccountID = &id
	}
	out.ControllerID = strings.TrimSpace(q.Get("controller_id"))
	out.ControlledID = strings.TrimSpace(q.Get("controlled_id"))
	out.SessionID = strings.TrimSpace(q.Get("session_id"))

	if v := strings.TrimSpace(q.Get("direction")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return out, false
		}
		d := model.Direction(n)
		if !d.Valid() {
			return out, false
		}
		out.Direction = &d
	}
	if v := strings.TrimSpace(q.Get("result")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return out, false
		}
		res := model.SessionResult(n)
		if !res.Valid() {
			return out, false
		}
		out.Result = &res
	}
	if v := strings.TrimSpace(q.Get("link_type")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return out, false
		}
		lt := model.LinkType(n)
		if !lt.Valid() {
			return out, false
		}
		out.LinkType = &lt
	}
	if v := strings.TrimSpace(q.Get("from_ms")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return out, false
		}
		out.FromMs = &n
	}
	if v := strings.TrimSpace(q.Get("to_ms")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return out, false
		}
		out.ToMs = &n
	}
	limit, offset, ok := parsePaging(q.Get("limit"), q.Get("offset"))
	if !ok {
		return out, false
	}
	out.Limit, out.Offset = limit, offset
	return out, true
}

// parseLoginQuery 把 URL 查询参数解析为登录记录检索条件。
func parseLoginQuery(r *http.Request) (model.LoginQuery, bool) {
	q := r.URL.Query()
	out := model.LoginQuery{}

	if v := strings.TrimSpace(q.Get("account_id")); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return out, false
		}
		out.AccountID = &id
	}
	out.DeviceID = strings.TrimSpace(q.Get("device_id"))

	if v := strings.TrimSpace(q.Get("action")); v != "" {
		a := model.LoginAction(v)
		if !a.Valid() {
			return out, false
		}
		out.Action = a
	}
	if v := strings.TrimSpace(q.Get("result")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return out, false
		}
		res := model.SessionResult(n)
		if !res.Valid() {
			return out, false
		}
		out.Result = &res
	}
	if v := strings.TrimSpace(q.Get("from_ms")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return out, false
		}
		out.FromMs = &n
	}
	if v := strings.TrimSpace(q.Get("to_ms")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return out, false
		}
		out.ToMs = &n
	}
	limit, offset, ok := parsePaging(q.Get("limit"), q.Get("offset"))
	if !ok {
		return out, false
	}
	out.Limit, out.Offset = limit, offset
	return out, true
}

// parsePaging 解析 limit / offset；缺省为 100 / 0。
func parsePaging(rawLimit, rawOffset string) (int, int, bool) {
	limit, offset := 0, 0
	if v := strings.TrimSpace(rawLimit); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, 0, false
		}
		limit = n
	}
	if v := strings.TrimSpace(rawOffset); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, 0, false
		}
		offset = n
	}
	return limit, offset, true
}

// handler 汇总 HTTP 处理器所需的依赖。
//
// 直接依赖业务层接口（而非具体实现），便于测试中替换为假实现。
type handler struct {
	svc      service.Service
	resolver *Resolver
	log      *slog.Logger
}
