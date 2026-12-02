package server

// egress.go —— 网络出站锁定（阶段 C）的服务端配置与规则生成。
//
// 约束（重要）：后端容器没有 docker.sock、没有 NET_ADMIN、没有 iptables，
// 所以这里【不直接下发】iptables 规则。职责边界：
//   - 配置管理：存 settings（默认全关），走 /api/settings。
//   - 规则预览：/api/egress/preview 纯计算，读任务授权范围 + 配置，生成与
//     scripts/egress-lock.sh 一致的规则与可复制命令，不发包、不改系统。
//   - 实际下发：由用户在宿主机 root 执行 egress-lock.sh apply（阶段 B 已交付）。
//
// 这样设计是诚实的：不假装"后台一键生效"，把配置与下发分开，适配容器物理边界。

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// validIPOrCIDR 粗校验：纯 IP 或 CIDR 文本合法即通过（不解析域名、不发包）。
func validIPOrCIDR(s string) bool {
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err == nil
	}
	return net.ParseIP(s) != nil
}

const (
	settingEgressEnabled     = "egress.enforcement"       // 总开关（默认 false）
	settingEgressTaskScoped  = "egress.task_scoped"       // 按 task_scope 自动放行（默认 true）
	settingEgressAllowInfra  = "egress.allow_infra"       // 放行基础设施（默认 true）
	settingEgressExtraAllow  = "egress.extra_allow"       // 手动追加白名单（逗号分隔 IP/CIDR）
	settingEgressContainerIP = "egress.container_ip"      // 目标容器 IP（用于生成命令；默认空=提示用户填）
	settingEgressInfraTarget = "egress.infra_targets"     // 基础设施目标 IP/CIDR（逗号分隔）
)

// egressConfig 是出站锁定的配置快照。
type egressConfig struct {
	Enabled     bool   // 总开关
	TaskScoped  bool   // 按任务范围自动放行
	AllowInfra  bool   // 放行基础设施
	ExtraAllow  string // 手动追加白名单
	ContainerIP string // 目标容器 IP
	InfraTarget string // 基础设施目标
}

// loadEgressConfig 从 settings 读取配置（带默认值：全部关闭/安全默认）。
func loadEgressConfig(pg *db.DB) egressConfig {
	if pg == nil {
		return egressConfig{TaskScoped: true, AllowInfra: true}
	}
	return egressConfig{
		Enabled:     pg.GetBool(settingEgressEnabled, false),
		TaskScoped:  pg.GetBool(settingEgressTaskScoped, true),
		AllowInfra:  pg.GetBool(settingEgressAllowInfra, true),
		ExtraAllow:  settingText(pg, settingEgressExtraAllow),
		ContainerIP: settingText(pg, settingEgressContainerIP),
		InfraTarget: settingText(pg, settingEgressInfraTarget),
	}
}

func settingText(pg *db.DB, key string) string {
	v, _, _ := pg.GetSetting(key)
	return strings.TrimSpace(v)
}

// normalizeAllowList 解析逗号分隔的 IP/CIDR 列表：去空、去重、排序，非法项丢弃。
// 只做格式粗校验（IP 或 CIDR 文本），不做 DNS 解析（不发包）。
func normalizeAllowList(s string) []string {
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		v := strings.TrimSpace(part)
		if v == "" || seen[v] {
			continue
		}
		if !validIPOrCIDR(v) {
			continue
		}
		seen[v] = true
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// taskAuthorizedIPs 读取任务的授权 IP/CIDR（仅 ip/cidr 两类，不含域名/公司）。
func (s *Server) taskAuthorizedIPs(taskID int64) ([]string, error) {
	rows, err := s.m.pg.Assets().ListTaskScope(taskID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		if r.Kind == "ip" || r.Kind == "cidr" {
			if v := strings.TrimSpace(r.Net); v != "" {
				out = append(out, v)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// buildEgressRules 生成 iptables 规则列表（顺序即生效顺序，与 egress-lock.sh 一致）。
// 纯函数：不发任何包、不访问系统。
func buildEgressRules(containerIP string, allowed, infra []string, dns, loopback bool) []string {
	rules := []string{}
	if containerIP == "" {
		return rules
	}
	rules = append(rules, fmt.Sprintf("-s %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", containerIP))
	if loopback {
		rules = append(rules, fmt.Sprintf("-s %s -d 127.0.0.0/8 -j ACCEPT", containerIP))
	}
	if dns {
		rules = append(rules,
			fmt.Sprintf("-s %s -p udp --dport 53 -j ACCEPT", containerIP),
			fmt.Sprintf("-s %s -p tcp --dport 53 -j ACCEPT", containerIP))
	}
	for _, t := range infra {
		rules = append(rules, fmt.Sprintf("-s %s -d %s -j ACCEPT", containerIP, t))
	}
	for _, ip := range allowed {
		rules = append(rules, fmt.Sprintf("-s %s -d %s -j ACCEPT", containerIP, ip))
	}
	rules = append(rules, fmt.Sprintf("-s %s -j DROP", containerIP))
	return rules
}
