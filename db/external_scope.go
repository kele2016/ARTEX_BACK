package db

// 外部资产探测（FOFA / QUAKE）结果纳入扫描前的范围闸门。
//
// 这是防「Agent/外部数据源发现新资产 → 自动纳入 → 扫未授权 IP」的硬闸门，
// 与 task_scope.go 的 authorizedIPRanges 同一安全模型：用户为任务登记的
// IP/CIDR 与域名范围之外的一律判为越界，禁止导入（更禁止据此扫描/渗透）。
//
// 全部为纯函数，无 DB / 无网络，便于无 PG 单测与 server 层复用。

import (
	"net"
	"strings"
)

// AuthorizedScope 是任务授权的资产范围（从 task_scope 归一化而来）。
// IPNets 为已解析的网段；Domains 为已规范化的域名/根域（小写、无尾点）。
// 任一为空都表示该类没有授权——注意：IPNets 为空时 IP 一律判越界，
// Domains 为空时域名一律判越界（fail-closed，与"默认关闭"的安全取向一致）。
type AuthorizedScope struct {
	IPNets  []*net.IPNet
	Domains []string
}

// Empty 报告是否完全没有登记任何范围。空范围时任何资产都不应被导入。
func (a AuthorizedScope) Empty() bool { return len(a.IPNets) == 0 && len(a.Domains) == 0 }

// normalizeScopeDomain 规范化域名：小写、去首尾空白与尾点、去 scheme/端口/路径。
// 失败（空/纯 IP）返回 ""。
func normalizeScopeDomain(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?"); i >= 0 {
		s = s[:i]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, ".")
	if s == "" || net.ParseIP(s) != nil {
		return ""
	}
	return s
}

// domainInScope 判断 host 是否落在授权域名内：完全相等或为其子域。
// 授权 example.com 时 www.example.com 通过；example.com.evil.com 不通过。
func domainInScope(host string, authorized []string) bool {
	h := normalizeScopeDomain(host)
	if h == "" {
		return false
	}
	for _, d := range authorized {
		d = normalizeScopeDomain(d)
		if d == "" {
			continue
		}
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// ipInScope 判断 ip 是否落在任一授权网段内。非法 IP 直接判越界。
func ipInScope(ip string, nets []*net.IPNet) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	for _, n := range nets {
		if n != nil && n.Contains(parsed) {
			return true
		}
	}
	return false
}

// DiscoveredAsset 是外部探测返回的一条候选资产。导入前逐条过范围闸门。
type DiscoveredAsset struct {
	Host   string // host 字段（可能是域名或 IP，可能带 scheme/端口）
	IP     string // 解析出的 IP（可为空）
	Domain string // 解析出的域名（可为空）
}

// ScopeVerdict 是一条候选资产的范围判定结果。
type ScopeVerdict struct {
	InScope bool   `json:"in_scope"`
	Reason  string `json:"reason,omitempty"`
}

// CheckDiscoveredInScope 对一条外部探测资产做范围判定（fail-closed）：
//   - 空范围 → 拒绝（任务未登记任何授权范围，不允许外部资产纳入）
//   - 有 IP 且在授权网段内 → 通过
//   - 无 IP 但有域名且在授权域名内 → 通过（纯域名资产）
//   - 其它 → 拒绝，并写明是被 IP 还是域名闸门挡下
//
// 注意：IP 存在但越界、域名却命中时仍判越界——防止"用授权域名给越界 IP 洗白"。
// 只有完全无 IP 的域名资产才走域名闸门。
func CheckDiscoveredInScope(a DiscoveredAsset, scope AuthorizedScope) ScopeVerdict {
	if scope.Empty() {
		return ScopeVerdict{Reason: "任务未登记授权范围（IP/域名均为空），外部资产一律不纳入"}
	}
	ip := strings.TrimSpace(a.IP)
	if ip == "" {
		// 从 host 里兜底提取裸 IP。
		if h := normalizeScopeHost(a.Host); h != "" && net.ParseIP(h) != nil {
			ip = h
		}
	}
	if ip != "" {
		if !ipInScope(ip, scope.IPNets) {
			return ScopeVerdict{Reason: "IP " + ip + " 不在任务授权 IP 范围内"}
		}
		return ScopeVerdict{InScope: true}
	}
	// 无 IP：纯域名资产走域名闸门。
	dom := a.Domain
	if dom == "" {
		dom = a.Host
	}
	if domainInScope(dom, scope.Domains) {
		return ScopeVerdict{InScope: true}
	}
	return ScopeVerdict{Reason: "域名 " + normalizeScopeDomain(dom) + " 不在任务授权域名范围内"}
}

// normalizeScopeHost 把 host 字段规整为裸 host（去 scheme/端口/路径，保留 IP 字面量）。
func normalizeScopeHost(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?"); i >= 0 {
		s = s[:i]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	return strings.Trim(s, ".")
}
