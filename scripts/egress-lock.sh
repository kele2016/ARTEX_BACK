#!/usr/bin/env bash
# ARTEX 扫描目标出站白名单（网络层硬锁）—— 在【宿主机】以 root 执行。
#
# 作用：让指定容器只能连「任务授权 IP + 必要基础设施」，其余出站全部 DROP。
# 这是唯一能真正“锁死”扫描范围的一层——agent/nmap/脚本/DNS 解析后的真实连接都绕不过。
#
# 用法：
#   sudo ./egress-lock.sh apply   <容器IP> <授权IP或CIDR,逗号分隔>   应用白名单
#   sudo ./egress-lock.sh preview <容器IP> <授权IP或CIDR,逗号分隔>   只打印规则，不生效
#   sudo ./egress-lock.sh status                                     查看当前注入的规则
#   sudo ./egress-lock.sh unblock <容器IP>                          移除该容器的全部规则
#
# 示例（选件实验室 15 个授权 IP）：
#   sudo ./egress-lock.sh preview 172.18.0.3 "10.103.224.13,10.103.224.19,..."
#   sudo ./egress-lock.sh apply   172.18.0.3 "10.103.224.13,10.103.224.19,..."
#
# 基础设施放行（可通过环境变量覆盖）：
#   INFRA_TARGETS   额外放行的目标(IP/CIDR)，逗号分隔（PG、LLM 网关、代理等）
#   DNS_PORT        放行 UDP/TCP 53，默认 1（放行）
#   LOOPBACK        放行 127.0.0.0/8，默认 1
#   CHAIN           iptables 链，默认 DOCKER-USER
#
# 安全语义：
#   - 规则用 -s <容器IP> 精确限定，只影响目标容器，不动其它容器/宿主机。
#   - ESTABLISHED,RELATED 放行，保证已有连接（含 PG 长连接）不被切断。
#   - 幂等：apply 前先清掉该容器的旧规则，再插入新规则。
#   - 用注释 ARTEX_EGRESS:<容器IP> 标记，status/unblock 靠它识别。
#   - 所有规则 -I 插到链【顶部】，排在沙箱原有 REJECT 规则之前。

set -euo pipefail

CHAIN="${CHAIN:-DOCKER-USER}"
DNS_PORT="${DNS_PORT:-1}"
LOOPBACK="${LOOPBACK:-1}"
MARK_PREFIX="ARTEX_EGRESS"

die() { echo "ERROR: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" -eq 0 ] || die "请用 root 执行（sudo）"; }
need_iptables() { command -v iptables >/dev/null 2>&1 || die "未找到 iptables，请先安装（apt: iptables / alpine: apk add iptables）"; }

# 生成规则主体数组（不含 -A/-I 和注释）。全局数组 RULES，顺序即期望的生效顺序（顶→底）。
build_rule_list() {
  local target="$1" allowed="$2"
  RULES=()
  RULES+=("-s $target -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
  [ "$LOOPBACK" = "1" ] && RULES+=("-s $target -d 127.0.0.0/8 -j ACCEPT")
  if [ "$DNS_PORT" = "1" ]; then
    RULES+=("-s $target -p udp --dport 53 -j ACCEPT")
    RULES+=("-s $target -p tcp --dport 53 -j ACCEPT")
  fi
  if [ -n "${INFRA_TARGETS:-}" ]; then
    IFS=',' read -ra infra <<< "$INFRA_TARGETS"
    for t in "${infra[@]}"; do
      t="$(echo "$t" | xargs)"; [ -z "$t" ] && continue
      RULES+=("-s $target -d $t -j ACCEPT")
    done
  fi
  IFS=',' read -ra items <<< "$allowed"
  for ip in "${items[@]}"; do
    ip="$(echo "$ip" | xargs)"; [ -z "$ip" ] && continue
    RULES+=("-s $target -d $ip -j ACCEPT")
  done
  # 兜底 DROP 必须最后（生效顺序最底）
  RULES+=("-s $target -j DROP")
}

# 删除该容器带标记的全部规则（按注释精确匹配整行）。
flush_marked() {
  # 用行号删除：iptables -S 的规范串与插入串顺序可能不同（如 ESTABLISHED,RELATED），
  # 按规则内容 -D 会 "Bad rule"。改为从 -L --line-numbers 取行号，倒序删除。
  local target="$1"
  local mark="$MARK_PREFIX:$target"
  local nums
  nums="$(iptables -L "$CHAIN" -n --line-numbers 2>/dev/null \
    | grep -F "$mark" \
    | awk '{print $1}' \
    | sort -rn || true)"
  local n
  for n in $nums; do
    iptables -D "$CHAIN" "$n" || die "删除规则失败(行号 $n)"
  done
}

apply_rules() {
  local target="$1" allowed="$2" mark="$MARK_PREFIX:$1" i
  [ -n "$target" ] || die "容器 IP 不能为空"
  echo "$target" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || die "容器 IP 格式无效: $target"
  build_rule_list "$target" "$allowed"
  flush_marked "$target"
  # 逆序 -I 插入：最后一条(DROP)先插到顶部，再插倒数第二条……最终顶部顺序 = RULES 正序。
  # 用 POSIX while 循环（兼容 busybox ash），不用 bash 的 for(( ))。
  i=$(( ${#RULES[@]} - 1 ))
  while [ "$i" -ge 0 ]; do
    iptables -I "$CHAIN" 1 ${RULES[$i]} -m comment --comment "$mark"
    i=$(( i - 1 ))
  done
  local cnt=0; IFS=',' read -ra items <<< "$allowed"; for ip in "${items[@]}"; do ip="$(echo "$ip"|xargs)"; [ -n "$ip" ] && cnt=$((cnt+1)); done
  echo "APPLIED: $target 出站白名单已生效（$cnt 个授权目标，${#RULES[@]} 条规则，注释标记 $mark）"
}

case "${1:-}" in
  preview)
    need_iptables
    [ $# -ge 3 ] || die "用法: $0 preview <容器IP> <授权IP列表>"
    build_rule_list "$2" "$3"
    echo "# 目标容器: $2  链: $CHAIN  （以下规则将按此顺序插到链顶部）"
    i=1; for r in "${RULES[@]}"; do printf '%2d) %s\n' "$i" "$r"; i=$((i+1)); done
    ;;
  apply)
    need_root; need_iptables
    [ $# -ge 3 ] || die "用法: $0 apply <容器IP> <授权IP列表>"
    apply_rules "$2" "$3"
    ;;
  status)
    need_iptables
    iptables -S "$CHAIN" 2>/dev/null | grep -F "$MARK_PREFIX" || echo "（无本脚本注入的规则）"
    ;;
  unblock)
    need_root; need_iptables
    [ $# -ge 2 ] || die "用法: $0 unblock <容器IP>"
    flush_marked "$2"
    echo "UNBLOCKED: $2 的白名单规则已移除"
    ;;
  *)
    echo "ARTEX 出站白名单（网络层硬锁）"
    echo "用法: $0 {apply|preview|status|unblock} [参数]"
    echo "  preview <容器IP> <授权IP列表>   预览规则（不生效）"
    echo "  apply   <容器IP> <授权IP列表>   应用白名单"
    echo "  status                          查看已注入规则"
    echo "  unblock <容器IP>                移除规则"
    ;;
esac
