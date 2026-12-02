"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, NetworkIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { EgressPreview, Settings, Task } from "@/lib/types";

/**
 * 网络出站锁定卡片（阶段 C）。
 *
 * 边界（务必保持）：后端容器无 docker.sock / 无 iptables，不能直接下发规则。
 * 本卡片只做【配置管理 + 规则预览 + 生成下发命令】；实际生效由用户在宿主机
 * root 执行 scripts/egress-lock.sh apply 完成。默认全关。
 */
export function EgressCard({ settings, onSaved }: { settings: Settings | null; onSaved: (s: Settings) => void }) {
  const [enabled, setEnabled] = React.useState(false);
  const [taskScoped, setTaskScoped] = React.useState(true);
  const [allowInfra, setAllowInfra] = React.useState(true);
  const [extraAllow, setExtraAllow] = React.useState("");
  const [containerIP, setContainerIP] = React.useState("");
  const [infraTargets, setInfraTargets] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [selectedTask, setSelectedTask] = React.useState("");
  const [preview, setPreview] = React.useState<EgressPreview | null>(null);
  const [previewing, setPreviewing] = React.useState(false);
  const [copied, setCopied] = React.useState(false);

  React.useEffect(() => {
    if (!settings) return;
    setEnabled(!!settings.egress_enforcement);
    setTaskScoped(settings.egress_task_scoped !== false);
    setAllowInfra(settings.egress_allow_infra !== false);
    setExtraAllow(settings.egress_extra_allow ?? "");
    setContainerIP(settings.egress_container_ip ?? "");
    setInfraTargets(settings.egress_infra_targets ?? "");
  }, [settings]);

  React.useEffect(() => {
    api.tasks().then((r) => setTasks(r.tasks)).catch(() => setTasks([]));
  }, []);

  const save = () => {
    setSaving(true);
    api.setSettings({
      egress_enforcement: enabled,
      egress_task_scoped: taskScoped,
      egress_allow_infra: allowInfra,
      egress_extra_allow: extraAllow.trim(),
      egress_container_ip: containerIP.trim(),
      egress_infra_targets: infraTargets.trim(),
    })
      .then((s) => {
        onSaved(s);
        toast.success("出站锁定配置已保存（实际下发仍需在宿主机执行脚本）");
      })
      .catch((e) => toast.error("保存失败: " + (e as Error).message))
      .finally(() => setSaving(false));
  };

  const runPreview = () => {
    setPreviewing(true);
    setCopied(false);
    api.egressPreview(selectedTask ? Number(selectedTask) : undefined)
      .then(setPreview)
      .catch((e) => toast.error("预览失败: " + (e as Error).message))
      .finally(() => setPreviewing(false));
  };

  const copyCommand = async () => {
    if (!preview?.command) return;
    try {
      await navigator.clipboard.writeText(preview.command);
      setCopied(true);
      toast.success("命令已复制，请在宿主机 root 下执行");
    } catch {
      toast.error("复制失败，请手动选中命令复制");
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center justify-between">
          <span className="flex items-center gap-2">
            <NetworkIcon className="h-4 w-4" /> 网络出站锁定（扫描 IP 范围硬锁）
          </span>
          <Badge variant={enabled ? "default" : "secondary"}>{enabled ? "已开启" : "默认关闭"}</Badge>
        </CardTitle>
        <CardDescription>
          把容器的出站目标限制为「任务授权 IP + 必要基础设施」，其余一律丢弃——这是唯一能真正锁死扫描范围的一层。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-center justify-between rounded-md border p-3">
          <div>
            <Label htmlFor="egress-enabled" className="cursor-pointer">启用出站锁定配置</Label>
            <p className="text-muted-foreground text-xs">默认关闭。此开关控制配置生效于规则预览，不会自动下发 iptables。</p>
          </div>
          <Switch id="egress-enabled" checked={enabled} onCheckedChange={setEnabled} />
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <Label htmlFor="egress-task-scoped" className="cursor-pointer">按任务范围自动放行</Label>
              <p className="text-muted-foreground text-xs">放行 task_scope 里的授权 IP（默认开）</p>
            </div>
            <Switch id="egress-task-scoped" checked={taskScoped} onCheckedChange={setTaskScoped} />
          </div>
          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <Label htmlFor="egress-infra" className="cursor-pointer">放行基础设施</Label>
              <p className="text-muted-foreground text-xs">放行 DNS/PG/LLM（默认开，关掉会断链）</p>
            </div>
            <Switch id="egress-infra" checked={allowInfra} onCheckedChange={setAllowInfra} />
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <Label>目标容器 IP</Label>
            <Input value={containerIP} onChange={(e) => setContainerIP(e.target.value)} placeholder="如 172.18.0.3（docker inspect 可查）" />
          </div>
          <div className="space-y-1">
            <Label>基础设施目标（IP/CIDR，逗号分隔）</Label>
            <Input value={infraTargets} onChange={(e) => setInfraTargets(e.target.value)} placeholder="如 172.18.0.2,192.168.65.254" />
          </div>
        </div>
        <div className="space-y-1">
          <Label>手动追加白名单（IP/CIDR，逗号分隔）</Label>
          <Input value={extraAllow} onChange={(e) => setExtraAllow(e.target.value)} placeholder="除任务范围外额外放行的 IP，如 10.0.0.0/24" />
        </div>

        <div className="flex items-center gap-2">
          <Button onClick={save} disabled={saving}>{saving ? "保存中…" : "保存配置"}</Button>
          <span className="text-muted-foreground text-xs">首次使用请先保存配置，再预览规则。</span>
        </div>

        <div className="rounded-md border bg-muted/30 p-3 space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="flex-1 min-w-[200px] space-y-1">
              <Label>选择任务（读取其授权 IP 生成规则）</Label>
              <select
                className="border-input bg-background h-9 rounded-md border px-3 text-sm w-full"
                value={selectedTask}
                onChange={(e) => setSelectedTask(e.target.value)}
              >
                <option value="">— 不使用任务范围 —</option>
                {tasks.map((t) => (
                  <option key={t.id} value={t.id}>{t.name || `任务 #${t.id}`}（#{t.id}）</option>
                ))}
              </select>
            </div>
            <Button variant="outline" onClick={runPreview} disabled={previewing} className="gap-1">
              <ShieldAlertIcon className="h-4 w-4" /> {previewing ? "生成中…" : "预览规则与命令"}
            </Button>
          </div>

          {preview && (
            <div className="space-y-3">
              {preview.warning && <p className="text-amber-600 dark:text-amber-400 text-xs">⚠ {preview.warning}</p>}
              <p className="text-muted-foreground text-xs">
                授权 IP {preview.authorized_ips.length} 个 · 手动追加 {preview.extra_ips.length} 个 · 基础设施 {preview.infra.length} 个 · 共 {preview.rules.length} 条规则
              </p>

              {preview.allowed_ips.length > 0 && (
                <div className="rounded bg-background p-2 font-mono text-xs break-all max-h-24 overflow-auto">
                  {preview.allowed_ips.join(", ")}
                </div>
              )}

              <div className="space-y-1">
                <p className="text-xs font-medium">iptables 规则（预览，未下发）</p>
                <pre className="rounded bg-background p-2 font-mono text-xs overflow-auto max-h-40">
                  {preview.rules.join("\n") || "（无规则：请先配置容器 IP 与授权 IP）"}
                </pre>
              </div>

              {preview.command && (
                <div className="space-y-1">
                  <p className="text-xs font-medium">宿主机执行命令</p>
                  <div className="flex items-start gap-2">
                    <pre className="flex-1 rounded bg-background p-2 font-mono text-xs break-all whitespace-pre-wrap">{preview.command}</pre>
                    <Button size="sm" variant="outline" onClick={() => void copyCommand()} className="gap-1 shrink-0">
                      {copied ? <CheckIcon className="h-3 w-3" /> : <CopyIcon className="h-3 w-3" />}
                      {copied ? "已复制" : "复制"}
                    </Button>
                  </div>
                </div>
              )}

              <p className="text-muted-foreground text-xs">{preview.note}</p>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
