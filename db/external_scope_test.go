package db

// 外部资产探测范围闸门的纯函数单测（无 DB、无网络、无对外发包）。

import (
	"net"
	"testing"
)

func testScope(ips []string, domains []string) AuthorizedScope {
	var nets []*net.IPNet
	for _, c := range ips {
		_, n, err := net.ParseCIDR(c)
		if err == nil {
			nets = append(nets, n)
		}
	}
	return AuthorizedScope{IPNets: nets, Domains: domains}
}

func TestCheckDiscoveredInScope(t *testing.T) {
	// 事故场景：任务只授权 10.103.224.x，审计发现的 10.98.112.242 / 10.119.158.84 必须越界。
	scope := testScope([]string{"10.103.224.0/24", "192.168.1.7/32"}, []string{"target.com"})

	cases := []struct {
		name  string
		asset DiscoveredAsset
		want  bool
	}{
		{"授权 IP", DiscoveredAsset{IP: "10.103.224.105"}, true},
		{"授权单 IP", DiscoveredAsset{IP: "192.168.1.7"}, true},
		{"越界 IP（事故）", DiscoveredAsset{IP: "10.119.158.84"}, false},
		{"越界 IP（事故2）", DiscoveredAsset{IP: "10.98.112.242"}, false},
		{"host 兜底提取越界 IP", DiscoveredAsset{Host: "https://10.119.158.84:8080"}, false},
		{"授权根域", DiscoveredAsset{Domain: "target.com"}, true},
		{"授权域子域", DiscoveredAsset{Domain: "www.target.com"}, true},
		{"伪装子域", DiscoveredAsset{Domain: "target.com.evil.com"}, false},
		{"无关域名", DiscoveredAsset{Domain: "evil.com"}, false},
		// 关键：IP 越界但域名命中 → 仍拒绝（不给"用授权域名洗白越界 IP"的机会）。
		{"越界IP+授权域名", DiscoveredAsset{IP: "10.119.158.84", Domain: "www.target.com"}, false},
	}
	for _, c := range cases {
		got := CheckDiscoveredInScope(c.asset, scope)
		if got.InScope != c.want {
			t.Errorf("%s: InScope=%v want=%v (reason=%s)", c.name, got.InScope, c.want, got.Reason)
		}
	}
}

func TestCheckDiscoveredEmptyScopeFailsClosed(t *testing.T) {
	// 任务未登记任何范围 → fail-closed：任何资产都不纳入。
	empty := AuthorizedScope{}
	for _, a := range []DiscoveredAsset{
		{IP: "10.103.224.105"},
		{Domain: "target.com"},
	} {
		if got := CheckDiscoveredInScope(a, empty); got.InScope {
			t.Errorf("空范围不应放行任何资产: %+v", a)
		}
	}
}

func TestNormalizeScopeDomain(t *testing.T) {
	cases := []struct{ in, want string }{
		{"  WWW.Example.COM.  ", "www.example.com"},
		{"https://Target.com:8443/path", "target.com"},
		{"http://10.0.0.1/x", ""}, // IP 不是域名
		{"", ""},
	}
	for _, c := range cases {
		if got := normalizeScopeDomain(c.in); got != c.want {
			t.Errorf("normalizeScopeDomain(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
