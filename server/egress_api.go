package server

// egress_api.go —— 网络出站锁定的预览端点（纯计算，不发包、不下发）。

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// egressPreview 生成出站白名单规则与可复制的下发命令。
// GET /api/egress/preview?task_id=<id>
//
// 返回：
//   - enabled/config：当前配置（默认关闭）
//   - container_ip：目标容器 IP（配置里填的）
//   - authorized_ips：任务授权 IP（task_scope 的 ip/cidr）
//   - infra_targets：基础设施放行目标
//   - rules：iptables 规则列表（与 egress-lock.sh 一致）
//   - command：可复制的 apply 命令（宿主机 root 执行）
//   - warning：配置提示（如未填容器 IP、总开关未开等）
func (s *Server) egressPreview(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	cfg := loadEgressConfig(s.m.pg)
	taskID := int64(0)
	if raw := r.URL.Query().Get("task_id"); raw != "" {
		taskID, _ = strconv.ParseInt(raw, 10, 64)
	}

	// 授权 IP：任务范围内 ip/cidr（受 task_scoped 开关控制）
	authorized := []string{}
	if cfg.TaskScoped && taskID > 0 {
		ips, err := s.taskAuthorizedIPs(taskID)
		if err != nil {
			writeErr(w, 500, "读取任务授权范围失败: "+err.Error())
			return
		}
		authorized = ips
	}
	// 手动追加
	extra := normalizeAllowList(cfg.ExtraAllow)
	allowed := mergeUnique(authorized, extra)

	// 基础设施
	infra := []string{}
	if cfg.AllowInfra {
		infra = normalizeAllowList(cfg.InfraTarget)
	}

	rules := buildEgressRules(cfg.ContainerIP, allowed, infra, true, true)

	// 生成命令：用单引号包住列表，避免 shell 特殊字符问题。
	allowedCSV := strings.Join(allowed, ",")
	infraCSV := strings.Join(infra, ",")
	command := ""
	warning := ""
	if cfg.ContainerIP == "" {
		warning = "尚未配置目标容器 IP，无法生成规则与命令。请在下方填写（docker inspect 可查）。"
	} else if len(allowed) == 0 {
		warning = "没有可用授权 IP：请勾选「按任务范围自动放行」并选一个有范围的 task，或在手动白名单里填 IP。"
	} else {
		envPrefix := ""
		if infraCSV != "" {
			envPrefix = "INFRA_TARGETS='" + infraCSV + "' "
		}
		command = fmt.Sprintf("sudo %s./scripts/egress-lock.sh apply %s '%s'",
			envPrefix, cfg.ContainerIP, allowedCSV)
	}

	writeJSON(w, 200, map[string]any{
		"enabled":        cfg.Enabled,
		"task_scoped":    cfg.TaskScoped,
		"allow_infra":    cfg.AllowInfra,
		"container_ip":   cfg.ContainerIP,
		"extra_allow":    cfg.ExtraAllow,
		"infra_targets":  cfg.InfraTarget,
		"authorized_ips": authorized,
		"extra_ips":      extra,
		"allowed_ips":    allowed,
		"infra":          infra,
		"rules":          rules,
		"command":        command,
		"warning":        warning,
		"note":           "规则仅为预览，未下发、未发包。实际生效需在宿主机 root 执行 apply 命令；脚本见 scripts/egress-lock.sh。",
	})
}

// mergeUnique 合并两个已规范化的列表，去重排序。
func mergeUnique(a, b []string) []string {
	seen := map[string]bool{}
	for _, v := range append(append([]string{}, a...), b...) {
		if v != "" {
			seen[v] = true
		}
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
