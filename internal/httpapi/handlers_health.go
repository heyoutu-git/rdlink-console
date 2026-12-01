package httpapi

import (
	"net/http"
	"time"
)

// healthResponse 是存活探测响应。
type healthResponse struct {
	Status string `json:"status"`
	TimeMs int64  `json:"time_ms"`
}

// health 返回服务存活状态。
//
// 不探测数据库：数据库故障由业务请求暴露（503 由上层的 readiness 区分），
// 这里只回答"进程是否在跑"，避免探针把瞬时锁等待误判为宕机。
func (h *handler) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, h.log, http.StatusOK, healthResponse{
		Status: "ok",
		TimeMs: time.Now().UnixMilli(),
	})
}

// versionResponse 是版本信息响应。
type versionResponse struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Protocol 是留痕上报契约的版本，客户端据此判断兼容性。
	Protocol string `json:"protocol"`
}

// protocolVersion 是上报契约版本；字段口径变更时必须递增。
const protocolVersion = "1"

// version 返回服务名与版本，供客户端在配置阶段做兼容性自检。
func (h *handler) version(version string) http.HandlerFunc {
	if version == "" {
		version = "dev"
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, h.log, http.StatusOK, versionResponse{
			Name:     "rdlink-console",
			Version:  version,
			Protocol: protocolVersion,
		})
	}
}
