"use client";

import * as React from "react";

import { AlertTriangleIcon, CheckCircle2Icon, DatabaseIcon, RefreshCwIcon, SearchIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";

type ExtStatus = {
  enabled: boolean;
  provider: string;
  fofa_email: string;
  fofa_set: boolean;
  quake_set: boolean;
};

type QueryRow = {
  host: string;
  ip: string;
  port: string;
  protocol: string;
  domain: string;
  title: string;
  in_scope: boolean;
  reason?: string;
};

type CacheEntry = {
  id: number;
  provider: string;
  query: string;
  total: number;
  hit_count: number;
  created_at: string;
  refreshed_at: string;
};

/**
 * 外部资产探测面板（FOFA / QUAKE）。
 *
 * 安全语义（务必保持）：
 *  1. 功能默认关闭 —— 未打开开关时所有查询/导入端点直接 403。
 *  2. 查询结果只进本地缓存（省积分），不进资产库。
 *  3. 缓存里的资产默认不在任何扫描任务里；只有人工逐条勾选 + 范围校验通过，
 *     才会导入资产库并（可选）加入任务范围。
 */
export function ExternalDiscoveryPanel() {
  const [status, setStatus] = React.useState<ExtStatus | null>(null);
  const [provider, setProvider] = React.useState<"fofa" | "quake">("fofa");
  const [email, setEmail] = React.useState("");
  const [key, setKey] = React.useState("");
  const [token, setToken] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [taskId, setTaskId] = React.useState("");
  const [rows, setRows] = React.useState<QueryRow[]>([]);
  const [selected, setSelected] = React.useState<Set<number>>(new Set());
  const [addToTaskScope, setAddToTaskScope] = React.useState(false);
  const [fromCache, setFromCache] = React.useState(false);
  const [note, setNote] = React.useState("");
  const [cache, setCache] = React.useState<CacheEntry[]>([]);
  const [busy, setBusy] = React.useState(false);

  const loadStatus = React.useCallback(async () => {
    try {
      const s = await api.externalStatus();
      setStatus(s);
      setProvider(s.provider === "quake" ? "quake" : "fofa");
      setEmail(s.fofa_email ?? "");
    } catch (e) {
      toast.error("读取外部探测配置失败: " + (e as Error).message);
    }
  }, []);

  const loadCache = React.useCallback(async () => {
    if (!status?.enabled) return;
    try {
      const r = await api.externalCacheList();
      setCache(r.entries ?? []);
    } catch {
      // 关闭时缓存接口 403，静默忽略。
    }
  }, [status?.enabled]);

  React.useEffect(() => {
    void loadStatus();
  }, [loadStatus]);
  React.useEffect(() => {
    void loadCache();
  }, [loadCache]);

  const saveConfig = async () => {
    setBusy(true);
    try {
      const body: Record<string, unknown> = { enabled: true, provider };
      if (email.trim()) body.email = email.trim();
      if (key.trim()) body.key = key.trim();
      if (token.trim()) body.token = token.trim();
      await api.externalConfig(body as Parameters<typeof api.externalConfig>[0]);
      toast.success("已保存并开启外部探测（默认关闭，本次为手动开启）");
      await loadStatus();
    } catch (e) {
      toast.error("保存失败: " + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const toggleEnabled = async (next: boolean) => {
    setBusy(true);
    try {
      await api.externalConfig({ enabled: next });
      toast.success(next ? "已开启外部探测" : "已关闭外部探测");
      await loadStatus();
    } catch (e) {
      toast.error("操作失败: " + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const runQuery = async (refresh: boolean) => {
    if (!query.trim()) {
      toast.error("请填写查询语法");
      return;
    }
    setBusy(true);
    try {
      const r = await api.externalQuery({
        query: query.trim(),
        task_id: taskId ? Number(taskId) : undefined,
        refresh,
      });
      setRows(r.rows ?? []);
      setFromCache(r.from_cache);
      setNote(r.note ?? "");
      setSelected(new Set());
      toast.success(`${r.from_cache ? "命中本地缓存" : "查询完成"}，共 ${r.rows?.length ?? 0} 条`);
      await loadCache();
    } catch (e) {
      toast.error("查询失败: " + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const doImport = async () => {
    const tid = Number(taskId);
    if (!tid || tid <= 0) {
      toast.error("导入必须填写目标 task_id（用于范围校验）");
      return;
    }
    if (selected.size === 0) {
      toast.error("请先勾选要导入的资产（仅勾选 = 人工确认）");
      return;
    }
    const chosen = Array.from(selected)
      .map((i) => rows[i])
      .filter(Boolean)
      .map((r) => ({ host: r.host, ip: r.ip, port: r.port, protocol: r.protocol, domain: r.domain, title: r.title }));
    setBusy(true);
    try {
      const r = await api.externalImport({
        task_id: tid,
        confirm_in_scope: true,
        add_to_task_scope: addToTaskScope,
        assets: chosen,
      });
      toast.success(`导入完成：入库 ${r.imported}，拒绝 ${r.rejected}（越界或失败），加入任务范围 ${r.scoped}`);
      setNote(r.note ?? "");
      const rejected = (r.details ?? []).filter((d) => !d.in_scope);
      if (rejected.length) {
        toast.warning(`${rejected.length} 条被范围闸门拒绝，未入库`);
      }
      // 移除已导入行
      setRows((prev) => prev.filter((_, i) => !selected.has(i)));
      setSelected(new Set());
    } catch (e) {
      toast.error("导入失败: " + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const inScopeCount = rows.filter((r) => r.in_scope).length;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center justify-between">
            <span className="flex items-center gap-2">
              <ShieldAlertIcon className="h-4 w-4" /> 外部资产探测（FOFA / QUAKE）
            </span>
            <span className="flex items-center gap-2">
              <Badge variant={status?.enabled ? "default" : "secondary"}>
                {status?.enabled ? "已开启" : "默认关闭"}
              </Badge>
              <Button size="sm" variant="outline" onClick={() => void toggleEnabled(!status?.enabled)} disabled={busy}>
                {status?.enabled ? "关闭功能" : "开启功能"}
              </Button>
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-muted-foreground text-sm">
            查询结果只进本地缓存（避免重复查询消耗积分），<b>不进资产库</b>；缓存中的资产默认不在任何扫描任务里。
            只有人工勾选 + 范围校验通过后，才会导入资产库并加入指定任务。功能默认关闭。
          </p>
          <div className="flex flex-wrap items-end gap-3">
            <div className="space-y-1">
              <Label>数据源</Label>
              <select
                className="border-input bg-background h-9 rounded-md border px-3 text-sm"
                value={provider}
                onChange={(e) => setProvider(e.target.value as "fofa" | "quake")}
              >
                <option value="fofa">FOFA</option>
                <option value="quake">QUAKE（360）</option>
              </select>
            </div>
            {provider === "fofa" ? (
              <>
                <div className="space-y-1">
                  <Label>FOFA 邮箱</Label>
                  <Input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="账号邮箱" />
                </div>
                <div className="space-y-1">
                  <Label>FOFA API Key</Label>
                  <Input type="password" value={key} onChange={(e) => setKey(e.target.value)} placeholder={status?.fofa_set ? "已配置（留空保留）" : "API Key"} />
                </div>
              </>
            ) : (
              <div className="space-y-1">
                <Label>QUAKE Token</Label>
                <Input type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder={status?.quake_set ? "已配置（留空保留）" : "X-QuakeToken"} />
              </div>
            )}
            <Button onClick={() => void saveConfig()} disabled={busy || !status?.enabled}>保存凭据</Button>
          </div>
          {!status?.enabled && (
            <p className="text-amber-600 dark:text-amber-400 flex items-center gap-2 text-sm">
              <AlertTriangleIcon className="h-4 w-4" /> 功能当前关闭。请先点「开启功能」再保存凭据与查询。
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>查询与人工确认</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[240px] space-y-1">
              <Label>查询语法（FOFA / QUAKE 原生语法）</Label>
              <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={'如 domain="example.com" 或 title="Login"'} />
            </div>
            <div className="space-y-1">
              <Label>目标 task_id（范围校验依据）</Label>
              <Input value={taskId} onChange={(e) => setTaskId(e.target.value)} placeholder="留空仅预览不判定范围" className="w-36" />
            </div>
            <Button onClick={() => void runQuery(false)} disabled={busy || !status?.enabled} className="gap-1">
              <SearchIcon className="h-4 w-4" /> 查询（优先缓存）
            </Button>
            <Button variant="outline" onClick={() => void runQuery(true)} disabled={busy || !status?.enabled} className="gap-1">
              <RefreshCwIcon className="h-4 w-4" /> 强制刷新（消耗积分）
            </Button>
          </div>
          {note && <p className="text-muted-foreground text-xs">{note}</p>}
          {fromCache && (
            <p className="flex items-center gap-1 text-emerald-600 dark:text-emerald-400 text-xs">
              <DatabaseIcon className="h-3 w-3" /> 本次命中本地缓存，未调用外部 API
            </p>
          )}

          {rows.length > 0 && (
            <>
              <div className="flex items-center justify-between">
                <p className="text-muted-foreground text-sm">
                  共 {rows.length} 条，<span className="text-emerald-600 dark:text-emerald-400">范围内 {inScopeCount}</span>，
                  越界 {rows.length - inScopeCount}（勾选仅适用于范围内条目）
                </p>
                <div className="flex items-center gap-2">
                  <label className="flex items-center gap-1 text-xs text-muted-foreground cursor-pointer">
                    <Checkbox checked={addToTaskScope} onCheckedChange={(c) => setAddToTaskScope(Boolean(c))} />
                    同时加入该任务扫描范围
                  </label>
                  <Button onClick={() => void doImport()} disabled={busy || selected.size === 0} className="gap-1">
                    <CheckCircle2Icon className="h-4 w-4" /> 导入选中 {selected.size} 条到任务
                  </Button>
                </div>
              </div>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-10">选择</TableHead>
                    <TableHead>Host</TableHead>
                    <TableHead>IP</TableHead>
                    <TableHead>端口</TableHead>
                    <TableHead>域名</TableHead>
                    <TableHead>标题</TableHead>
                    <TableHead>范围</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((r, i) => (
                    <TableRow key={`${r.ip}-${r.host}-${i}`}>
                      <TableCell>
                        <Checkbox
                          checked={selected.has(i)}
                          disabled={!r.in_scope}
                          onCheckedChange={(c) => {
                            setSelected((prev) => {
                              const next = new Set(prev);
                              if (c) next.add(i);
                              else next.delete(i);
                              return next;
                            });
                          }}
                        />
                      </TableCell>
                      <TableCell className="font-mono text-xs">{r.host || "-"}</TableCell>
                      <TableCell className="font-mono text-xs">{r.ip || "-"}</TableCell>
                      <TableCell>{r.port || "-"}</TableCell>
                      <TableCell className="font-mono text-xs">{r.domain || "-"}</TableCell>
                      <TableCell className="max-w-[180px] truncate">{r.title || "-"}</TableCell>
                      <TableCell>
                        <Badge variant={r.in_scope ? "default" : "destructive"} title={r.reason}>
                          {r.in_scope ? "范围内" : "越界"}
                        </Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><DatabaseIcon className="h-4 w-4" /> 本地查询缓存</CardTitle>
        </CardHeader>
        <CardContent>
          {cache.length === 0 ? (
            <p className="text-muted-foreground text-sm">暂无缓存。执行查询后结果会存到这里（不进资产库）。</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>数据源</TableHead>
                  <TableHead>查询语法</TableHead>
                  <TableHead>结果数</TableHead>
                  <TableHead>命中次数</TableHead>
                  <TableHead>刷新时间</TableHead>
                  <TableHead className="w-16">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {cache.map((c) => (
                  <TableRow key={c.id}>
                    <TableCell>{c.provider}</TableCell>
                    <TableCell className="font-mono text-xs max-w-[240px] truncate">{c.query}</TableCell>
                    <TableCell>{c.total}</TableCell>
                    <TableCell>{c.hit_count}</TableCell>
                    <TableCell className="text-xs">{new Date(c.refreshed_at).toLocaleString()}</TableCell>
                    <TableCell>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={async () => {
                          try {
                            await api.externalCacheDelete(c.id);
                            toast.success("缓存已删除");
                            await loadCache();
                          } catch (e) {
                            toast.error("删除失败: " + (e as Error).message);
                          }
                        }}
                      >
                        删除
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
