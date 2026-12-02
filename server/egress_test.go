package server

// 网络出站锁定的纯函数单测：规则生成 + 白名单规范化。
// 不发任何包、不访问系统 iptables。

import (
	"reflect"
	"testing"
)

func TestBuildEgressRulesOrder(t *testing.T) {
	rules := buildEgressRules(
		"172.18.0.3",
		[]string{"10.103.224.13", "10.103.224.19"},
		[]string{"172.18.0.2"},
		true, true,
	)
	want := []string{
		"-s 172.18.0.3 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-s 172.18.0.3 -d 127.0.0.0/8 -j ACCEPT",
		"-s 172.18.0.3 -p udp --dport 53 -j ACCEPT",
		"-s 172.18.0.3 -p tcp --dport 53 -j ACCEPT",
		"-s 172.18.0.3 -d 172.18.0.2 -j ACCEPT",
		"-s 172.18.0.3 -d 10.103.224.13 -j ACCEPT",
		"-s 172.18.0.3 -d 10.103.224.19 -j ACCEPT",
		"-s 172.18.0.3 -j DROP",
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules mismatch:\n got=%v\nwant=%v", rules, want)
	}
	// DROP 必须最后一条
	if rules[len(rules)-1] != "-s 172.18.0.3 -j DROP" {
		t.Errorf("DROP must be last")
	}
}

func TestBuildEgressRulesNoContainerIP(t *testing.T) {
	rules := buildEgressRules("", []string{"10.103.224.13"}, nil, true, true)
	if len(rules) != 0 {
		t.Fatalf("empty container IP should produce no rules, got %v", rules)
	}
}

func TestNormalizeAllowList(t *testing.T) {
	in := " 10.103.224.13 , 10.103.224.13,,10.103.224.0/24, bad-domain , 192.168.1.1 "
	got := normalizeAllowList(in)
	want := []string{"10.103.224.0/24", "10.103.224.13", "192.168.1.1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalize mismatch:\n got=%v\nwant=%v", got, want)
	}
}

func TestMergeUnique(t *testing.T) {
	got := mergeUnique([]string{"b", "a"}, []string{"a", "c"})
	want := []string{"a", "b", "c"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mergeUnique mismatch: got %v want %v", got, want)
	}
}
