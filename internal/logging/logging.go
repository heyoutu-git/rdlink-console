// Package logging 提供统一的日志构造与脱敏工具。
//
// 核心约定（对齐 PRD FR-11-10 与 §6.8）：
//   - 访问令牌、口令、密钥、服务器私钥**一律不得进入日志**；
//   - 请求日志默认只记录方法、路径、状态码、耗时、来源 IP（已按配置打码）；
//   - 需要记录请求体时，必须先经 RedactBody 收敛敏感字段。
package logging

import (
	"io"
	"log/slog"
	"strings"
)

// New 按配置构造 slog.Logger。
//
// level 取 debug/info/warn/error；format 取 text/json；addSource 控制是否输出调用位置。
func New(w io.Writer, level, format string, addSource bool) *slog.Logger {
	opts := &slog.HandlerOptions{
		Level:     parseLevel(level),
		AddSource: addSource,
	}
	var h slog.Handler
	if format == "json" {
		h = slog.NewJSONHandler(w, opts)
	} else {
		h = slog.NewTextHandler(w, opts)
	}
	return slog.New(h)
}

// parseLevel 把字符串映射为 slog.Level；未知值退化为 info。
func parseLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// sensitiveKeys 是绝不允许出现在日志中的字段名（小写比较）。
var sensitiveKeys = map[string]struct{}{
	"password":      {},
	"passwd":        {},
	"pwd":           {},
	"token":         {},
	"access_token":  {},
	"refresh_token": {},
	"authorization": {},
	"secret":        {},
	"jwt":           {},
	"jwt_secret":    {},
	"key":           {},
	"server_key":    {},
	"private_key":   {},
	"api_key":       {},
	"cookie":        {},
	"set-cookie":    {},
}

// RedactBody 返回一个已收敛敏感字段的浅拷贝，用于安全地记录请求体。
//
// 只处理一层键值对：审计上报的 payload 是扁平的，够用且不引入额外依赖。
// 值为 nil 或非 map 类型时原样返回，调用方需自行判断大小。
func RedactBody(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if _, hit := sensitiveKeys[strings.ToLower(strings.TrimSpace(k))]; hit {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = v
	}
	return out
}

// RedactQuery 对 URL 查询串做敏感参数掩码，形如 token=abc -> token=[REDACTED]。
func RedactQuery(raw string) string {
	if raw == "" {
		return ""
	}
	pairs := strings.Split(raw, "&")
	for i, p := range pairs {
		k, _, found := strings.Cut(p, "=")
		if !found {
			continue
		}
		if _, hit := sensitiveKeys[strings.ToLower(strings.TrimSpace(k))]; hit {
			pairs[i] = k + "=[REDACTED]"
		}
	}
	return strings.Join(pairs, "&")
}
