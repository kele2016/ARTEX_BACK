package agent

// 纯函数单测：置信度规范化 + 阴性结论自动降级判据（无 DB、无网络）。
// 背景：自研工具的阴性结论曾被当铁案事实导致规划者空转数轮。

import "testing"

func TestNormalizeFactConfidence(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", FactConfidenceObserved},
		{"  ", FactConfidenceObserved},
		{"observed", FactConfidenceObserved},
		{"OBSERVED", FactConfidenceObserved},
		{"inferred", FactConfidenceInferred},
		{"  Inferred ", FactConfidenceInferred},
		{"confirmed", FactConfidenceConfirmed},
		{"garbage", FactConfidenceObserved},
	}
	for _, c := range cases {
		if got := normalizeFactConfidence(c.in); got != c.want {
			t.Errorf("normalizeFactConfidence(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIsNegativeConclusion(t *testing.T) {
	negative := []string{
		"445 端口被封", "服务无响应", "参数不存在注入点", "不支持该方法",
		"unreachable host", "request blocked by WAF", "no response from server",
		"traffic filtered", "feature not supported",
	}
	for _, s := range negative {
		if !isNegativeConclusion(s) {
			t.Errorf("应判为阴性结论: %q", s)
		}
	}
	positive := []string{
		"识别到 nginx 1.25", "端口 80 开放", "返回 200 且标题为 Login",
		"fingerprint detected", "service is up",
	}
	for _, s := range positive {
		if isNegativeConclusion(s) {
			t.Errorf("不应判为阴性结论: %q", s)
		}
	}
}
