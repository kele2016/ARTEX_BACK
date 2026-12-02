package db

import (
	"net"
	"strings"
	"testing"
)

// TestStripHostPort covers the ip:port / [ipv6]:port stripping used by the
// ip/cidr scope path so a target like "10.0.188.136:3000" no longer 404s.
func TestStripHostPort(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.0.188.136:3000", "10.0.188.136"},          // the reported IP case
		{"10.0.188.136", "10.0.188.136"},               // bare IPv4 unchanged
		{"[2001:db8::1]:8080", "2001:db8::1"},          // bracketed IPv6 + port
		{"2001:db8::1", "2001:db8::1"},                 // bare IPv6 unchanged (has colons)
		{" 1.2.3.4:80 ", "1.2.3.4"},                    // trims surrounding space
		{"example.com:443", "example.com"},             // domain + port → bare host
		{"api.example.com:8080", "api.example.com"},    // subdomain + port
		{"example.com", "example.com"},                 // bare domain unchanged
	}
	for _, c := range cases {
		if got := stripHostPort(c.in); got != c.want {
			t.Errorf("stripHostPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestParseAuthorizedIPRanges 验证从 tasks.description 提取授权 IP/CIDR：
// 覆盖事故里那批 10.103.224.x 清单，且不能把描述里的普通数字/版本误当 IP。
func TestParseAuthorizedIPRanges(t *testing.T) {
	desc := "测试目标 10.103.224.105+10.103.224.106+10.103.224.107+10.103.224.108+10.103.224.109\n" +
		"备用 10.103.224.110, 10.103.224.111; 10.103.224.112/30 段\n" +
		"内网网关 10.103.224.19:8080 版本 3.5.1 不要动"
	got := parseAuthorizedIPRanges(desc)
	if len(got) == 0 {
		t.Fatal("期望从描述里解析出授权 IP，结果为空")
	}
	contains := func(ip string) bool {
		var n *net.IPNet
		if strings.Contains(ip, "/") {
			_, n, _ = net.ParseCIDR(ip)
		} else {
			n = &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(32, 32)}
		}
		return ipWithinAuthorized(n, got)
	}
	for _, want := range []string{
		"10.103.224.105", "10.103.224.109", "10.103.224.112", "10.103.224.19",
	} {
		if !contains(want) {
			t.Errorf("授权清单应包含 %s，实际未覆盖", want)
		}
	}
	// 事故里被通告的两个越界 IP，绝不能被解析进授权集
	for _, bad := range []string{"10.119.158.84", "10.98.112.242"} {
		if contains(bad) {
			t.Errorf("越界 IP %s 不应出现在授权清单里", bad)
		}
	}
}

// TestIPWithinAuthorizedScopeGate 是范围闸门的纯函数判定：
// agent/auto 写入的 ip/cidr 必须完全落在任务描述原始授权集内。
func TestIPWithinAuthorizedScopeGate(t *testing.T) {
	desc := "授权资产 10.103.224.105 + 10.103.224.106 + 10.103.224.0/28"
	auth := parseAuthorizedIPRanges(desc)
	check := func(v string) bool {
		_, n, err := net.ParseCIDR(v)
		if err != nil {
			t.Fatalf("无效 CIDR %q: %v", v, err)
		}
		return ipWithinAuthorized(n, auth)
	}
	cases := []struct {
		cidr string
		want bool
		why  string
	}{
		{"10.103.224.105/32", true, "授权清单内单行 IP → 放行"},
		{"10.103.224.106/32", true, "授权清单内单行 IP → 放行"},
		{"10.103.224.9/32", true, "落在授权 10.103.224.0/28 内 → 放行"},
		{"10.119.158.84/32", false, "事故越界 IP → 拒绝"},
		{"10.98.112.242/32", false, "事故越界 IP → 拒绝"},
		{"10.103.224.0/24", false, "试图把 /28 扩成 /24 → 拒绝（禁止放大网段）"},
		{"10.103.0.0/16", false, "试图扩大到 /16 → 拒绝"},
	}
	for _, c := range cases {
		if got := check(c.cidr); got != c.want {
			t.Errorf("ipWithinAuthorized(%s) = %v, want %v (%s)", c.cidr, got, c.want, c.why)
		}
	}
}

// TestParseAuthorizedIPRangesNoIP 验证按公司名/域名授权的任务（描述里无 IP）
// 解析为空 → 范围闸门不生效，保持历史行为，不误伤正常任务。
func TestParseAuthorizedIPRangesNoIP(t *testing.T) {
	if got := parseAuthorizedIPRanges("对 example.com 及其子公司做渗透测试"); len(got) != 0 {
		t.Errorf("无 IP 描述应返回空授权集，实际 %v", got)
	}
}
