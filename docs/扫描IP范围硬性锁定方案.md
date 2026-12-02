# ARTEX 扫描 IP 范围硬性锁定方案

> 针对任务「选件实验室」(#1)。本文件是设计说明，不含任何已执行改动。
> 环境事实采集于 2026-12-02，来源为只读查询（PG + docker inspect）。

## 1. 现状事实

| 项 | 实测值 |
|---|---|
| 任务描述授权 | 15 个 IP：`10.103.224.{13,19,44,70,89,99,100,104,105,107,127,187,214,228,246}` |
| task_scope 实际 | 17 条 = 15 条 `source=agent`（授权）+ **2 条 `source=auto`：`10.98.112.242`、`10.119.158.84`（当年越界遗留）** |
| `roe_enforcement` | 未设置 → `roeMode()` 默认 `warn`（只告警，不拦截） |
| 容器能力 | `CapAdd=null`、`Privileged=false`，容器内**无 iptables 命令** |
| 网络 | bridge `artex_back_default`，`172.18.0.0/16`，网关 `172.18.0.1`，artex 容器 `172.18.0.3`，postgres 同网段 |
| LLM 网关 | ① `http://host.docker.internal:8789/v1`（本机 relay）② `https://llmapi.csl.lenovo.com/v1` |
| 出站代理 | 宿主机 `127.0.0.1:10808` 可用（HTTP 200） |
| 数据库 | `postgres:5432`（同 bridge 网段） |

**结论**：当前边界里仍躺着两个越界 IP，且代码层不拦截。"锁死"必须落到网络出口。

## 2. 三层闸门设计

### 第 1 层：提示词 + add_task_scope 闸门（已有）
- 任务描述里的 15 个 IP 是"原始授权集"。
- `db/task_scope.go` 已保证 agent 不能写超出原始授权集的 IP（`source=agent` 校验）。
- 作用：防"写进范围"。**防不住"偷偷连"**。

### 第 2 层：RoE strict（改 1 个设置项，零代码）
- 设置 `roe_enforcement = strict`（settings 表）。
- 效果：agent 调用 Bash / WebFetch 时，提取命令文本里的 host 与 `task_scope` 比对，越界走人工审批；无 interceptor 时硬拒绝。
- 局限（重要）：
  - 只做**文本匹配**，脚本内硬编码 IP、DNS 解析后的真实连接、nmap 扫出新 IP 后的横向，都拦不住。
  - strict 模式下"审批通过"会放行这一次（不是绝对拒绝）。
- 定位：给 agent 即时、可读的反馈，配合第 3 层用。**不能单独作为"锁死"手段**。

### 第 3 层：网络层出站白名单（真正的锁死）
容器只能连白名单内的目标，任何进程（agent、nmap、脚本、curl）都绕不过。

## 3. 网络层落地点：宿主机 `DOCKER-USER` 链（不进容器）

容器无 `NET_ADMIN` 且无 iptables，所以**不在容器内做**。Docker 在宿主机 iptables 里预留了 `DOCKER-USER` 链：
- 该链在 docker 自己的转发规则**之前**匹配，专门给用户加规则。
- 容器重建、compose 重启都不影响它。
- 不需要给容器加特权，最小改动。

基本形式（示例，未执行）：
```bash
# 在宿主机（Windows Docker Desktop = Linux VM）执行
iptables -I DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -I DOCKER-USER -s <artex容器IP> -d <授权目标> -j ACCEPT
iptables -A DOCKER-USER -s <artex容器IP> -j DROP
```
> Windows Docker Desktop 下需在 Linux VM 内操作：`wsl -d docker-desktop ...` 或 `docker run --rm --privileged --network host alpine iptables ...`。

## 4. 白名单必须放行的"基础设施"

配错会导致 LLM 调用失败、任务跑不起来。以下必须放行（这就是你选的"自动放行基础设施"口径）：

| 目标 | 地址 | 用途 | 不放行的后果 |
|---|---|---|---|
| PostgreSQL | `172.18.0.x:5432`（同 bridge） | 数据读写 | 任务直接崩 |
| LLM relay | `host.docker.internal:8789` | 本地模型网关 | agent 无法推理 |
| LLM 网关 | `llmapi.csl.lenovo.com:443` | 备用/云端模型 | failover 失效 |
| DNS | 网关 `172.18.0.1:53` 或宿主 resolver | 域名解析 | 上面域名都连不上 |
| 本机回环 | `127.0.0.1` | 健康检查 | UI/健康失效 |
| 出站代理 | `host.docker.internal:10808` | 代理通道 | 需在容器侧另走时失效 |
| 扫描目标 | 任务的 15 个授权 IP | 业务 | 这正是要锁的范围 |

**关键**：扫描目标用 **IP 白名单**（不是域名），因为扫描走的是裸 IP；基础设施里只有 LLM 网关是域名，需单独放行其解析出的 IP 或整体放行该域名的 443。

## 5. 后台配置界面设计（按任务下发）

目标：像你之前提的"每个项目添加 IP 范围"那样，在后台配置，不用每次手敲 iptables。

数据模型（新增 settings / 表）：
```
egress_enforcement        bool   默认 false   # 总开关，默认关
egress_task_scoped        bool   默认 true    # 是否按 task_scope 动态生成白名单
egress_allow_infra        bool   默认 true    # 是否自动放行上表基础设施
egress_extra_allow        text   逗号分隔      # 用户手动追加的放行 IP/CIDR
```

下发流程（agent 启动任务时）：
1. 读任务 `task_scope` 里所有 `ip/cidr` 行 → 生成目标白名单。
2. 叠加基础设施放行（若开启）+ 用户追加白名单。
3. 调用宿主机侧 helper（独立小容器/脚本，持有 NET_ADMIN）重建 `DOCKER-USER` 规则。
4. 任务结束/暂停 → 清理该任务的规则（或整体 DROP 保持，只更新白名单）。

UI 位置：建议放在「系统设置 → 网络安全」新增一张卡：
- 总开关（默认关）
- "按任务范围自动放行"勾选
- "放行基础设施"勾选（带说明：关掉会切断 LLM/数据库）
- 手动追加白名单输入框（IP/CIDR，逗号分隔）
- 当前生效规则预览（只读，显示已下发的 allow 列表）

## 6. 落地步骤（建议顺序，可分阶段验收）

**阶段 A — 零代码、立即止血**
1. 删除 task_scope 里那 2 条 `source=auto` 的越界 IP（`10.98.112.242`、`10.119.158.84`）。
2. 设置 `roe_enforcement = strict`。
3. 验收：agent 明写越界 IP 被拒；scope 只剩 15 条授权 IP。

**阶段 B — 网络层硬锁（单任务验证）**
4. 在宿主机用 DOCKER-USER 链对「选件实验室」手工下发一次白名单规则（15 个 IP + 基础设施）。
5. 验收：从容器 `curl/nmap` 一个越界 IP → 连接被拒（超时/无路由）；授权 IP 正常；LLM 调用正常。

**阶段 C — 产品化**
6. 实现后台配置卡 + 按任务动态下发（第 5 节）。
7. 补审计日志：每次规则变更记录时间、任务、操作者、放行清单。

## 7. 风险与回退

| 风险 | 缓解 |
|---|---|
| 白名单漏配基础设施 → LLM/PG 断连 | "放行基础设施"默认开；下发前做连通性预检 |
| DOCKER-USER 规则残留 | 任务结束清理；提供一键 flush 脚本 |
| 只锁 single 任务，其他任务仍裸奔 | `egress_enforcement` 默认关，逐任务/全局按需开 |
| Docker Desktop 操作复杂 | 提供封装脚本，隐藏 WSL/特权容器细节 |
| 越界 IP 在 scope 里没清干净 | 阶段 A 先清理，再做网络层 |

## 8. 我的建议

你的目标是"强制锁死"，所以：
- 阶段 A 是**必做**的止血（尤其清掉那 2 条越界遗留 IP）。
- 阶段 B 是**真正满足"锁死"**的一步，建议先对「选件实验室」手工验证一次。
- 阶段 C 是把它变成后台可配置能力，符合你"每个项目配 IP 范围"的原始诉求。

三步都做，就是最稳的组合（你选的 C 方案）。
