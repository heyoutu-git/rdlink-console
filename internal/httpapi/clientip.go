package httpapi

import (
	"net"
	"net/http"
	"strings"
)

// Resolver 依据受信代理网段解析请求的真实来源 IP。
//
// 为什么需要它（PRD R-12）：若无条件采信 X-Forwarded-For，
// 攻击者只需伪造该头即可绕过登录失败计数与 IP 封禁 —— rustdesk-api 的
// RUSTDESK_API_GIN_TRUST_PROXY 默认信任所有代理，正是这类问题的典型。
//
// 本实现的策略：
//  1. 直连对端**不在**受信网段 → 一律使用 TCP 对端地址，忽略任何转发头；
//  2. 直连对端**在**受信网段 → 解析 X-Forwarded-For，**从右往左**取第一个
//     不在受信网段中的地址（右侧更接近服务端，被伪造的可能性更低）。
type Resolver struct {
	trusted []*net.IPNet
}

// NewResolver 构造解析器；cidrs 为空表示不信任任何代理。
func NewResolver(cidrs []string) (*Resolver, error) {
	r := &Resolver{}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			return nil, err
		}
		r.trusted = append(r.trusted, ipnet)
	}
	return r, nil
}

// TrustsProxy 报告是否配置了受信代理网段。
func (r *Resolver) TrustsProxy() bool { return r != nil && len(r.trusted) > 0 }

// ClientIP 返回本次请求的来源 IP 字符串；无法确定时返回空串。
func (r *Resolver) ClientIP(req *http.Request) string {
	if req == nil {
		return ""
	}
	peer := remoteIP(req.RemoteAddr)
	if peer == nil {
		return ""
	}
	if !r.trusts(peer) {
		return peer.String()
	}

	// 直连方是受信代理，才允许读取转发头。
	if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := net.ParseIP(strings.TrimSpace(parts[i]))
			if cand == nil {
				continue
			}
			if !r.trusts(cand) {
				return cand.String()
			}
		}
	}
	if xr := strings.TrimSpace(req.Header.Get("X-Real-IP")); xr != "" {
		if ip := net.ParseIP(xr); ip != nil && !r.trusts(ip) {
			return ip.String()
		}
	}
	return peer.String()
}

// trusts 报告给定 IP 是否落在受信网段内。
func (r *Resolver) trusts(ip net.IP) bool {
	if r == nil {
		return false
	}
	for _, n := range r.trusted {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// remoteIP 从 "host:port" 形式中提取 IP。
func remoteIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		// 可能是裸 IP（测试场景）。
		return net.ParseIP(strings.TrimSpace(remoteAddr))
	}
	return net.ParseIP(host)
}
