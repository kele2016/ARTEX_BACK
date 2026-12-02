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
  fofa: { enabled: boolean; email: string; set: boolean };
  quake: { enabled: boolean; set: boolean };
  enabled_sources: string[];
};

type QueryRow = {
  source?: string;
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

// 查询语法参考：点击即填入输入框。区分 QUAKE / FOFA 写法差异。
// 敏感词可能被平台拦截时，拆成多个 body 条件用 and 连接。
const QUERY_SNIPPETS: Array<{ label: string; query: string; hint?: string }> = [
  { label: "域名探测", query: 'domain:"*.LENOVO.COM"', hint: "FOFA 用 domain=\"...\"" },
  { label: "同证书", query: 'cert:"*.lenovo.com"', hint: "FOFA 用 cert=\"...\"" },
  { label: "证书产品型号", query: 'cert:"U-NAS"', hint: "按证书主题里的产品型号关联" },
  { label: "favicon 关联", query: 'domain:"*.LENOVO.COM" and favicon:"5ee31a894ca25bbbeb0caa8b55fdcb48"', hint: "FOFA 用 icon_hash=\"...\"" },
  { label: "响应包字符串", query: 'body:"Admin"', hint: "查询响应体包含指定字符串" },
  { label: "敏感词拆分", query: 'body:"发" and body:"票"', hint: "整词 body:\"发票\" 可能被封禁时拆开" },
];

/**
 * 外部资产探测面板（FOFA / QUAKE）。
 *
 * 安全语义（务必保持）：
 *  1. 功能默认关闭 —— 未打开开关时所有查询/导入端点直接 403。
 *  2. FOFA / QUAKE 两行独立配置，各自可单独启用或同时启用。
 *  3. 查询结果只进本地缓存（省积分），不进资产库。
 *  4. 缓存里的资产默认不在任何扫描任务里；只有人工逐条勾选 + 范围校验通过，
 *     才会导入资产库并（可选）加入任务范围。
 */
export function ExternalDiscoveryPanel() {
  const [status, setStatus] = React.useState<ExtStatus | null>(null);
  const [fofaEnabled, setFofaEnabled] = React.useState(false);
  const [quakeEnabled, setQuakeEnabled] = React.useState(false);
  const [email, setEmail] = React.useState("");
  const [key, setKey] = React.useState("");
  const [token, setToken] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [querySources, setQuerySources] = React.useState<string[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [rows, setRows] = React.useState<QueryRow[]>([]);
  const [selected, setSelected] = React.useState<Set<number>>(new Set());
  const [addToTaskScope, setAddToTaskScope] = React.useState(false);
  const [fromCache, setFromCache] = React.useState(false);
  const [note, setNote] = React.useState("");
  const [warnings, setWarnings] = React.useState<string[]>([]);
  const [cache, setCache] = React.useState<CacheEntry[]>([]);
  const [busy, setBusy] = React.useState(false);

  const loadStatus = React.useCallback(async () => {
    try {
      const s = await api.externalStatus();
      setStatus(s);
      setFofaEnabled(Boolean(s.fofa?.enabled));
      setQuakeEnabled(Boolean(s.quake?.enabled));
      setEmail(s.fofa?.email ?? "");
      // 来源勾选默认对齐已启用来源；用户可在此临时调整（不带 task_id 时生效）。
      setQuerySources((prev) => (prev.length ? prev : (s.enabled_sources ?? [])));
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
      await api.externalConfig({
        enabled: true,
        fofa_enabled: fofaEnabled,
        quake_enabled: quakeEnabled,
        email: email.trim() || undefined,
        key: key.trim() || undefined,
        token: token.trim() || undefined,
      });
      toast.success("已保存配置并开启外部探测（默认关闭，本次为手动开启）");
      setKey("");
      setToken("");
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

  const toggleSource = (src: string, checked: boolean) => {
    setQuerySources((prev) => {
      const set = new Set(prev);
      if (checked) set.add(src);
      else set.delete(src);
      return Array.from(set);
    });
  };

  const runQuery = async (refresh: boolean) => {
    if (!query.trim()) {
      toast.error("请填写查询语法");
      return;
    }
    setBusy(true);
    try {
      const body: Parameters<typeof api.externalQuery>[0] = {
        query: query.trim(),
        task_id: taskId ? Number(taskId) : undefined,
        refresh,
      };
      // 带 task_id 时来源由任务配置决定；此处 sources 仅在纯预览时生效。
      if (!body.task_id) body.sources = querySources;
      const r = await api.externalQuery(body);
      setRows(r.rows ?? []);
      setFromCache(r.from_cache);
      setNote(r.note ?? "");
      setWarnings(r.warnings ?? []);
      setSelected(new Set());
      const src = (r.sources ?? []).join("+") || "-";
      toast.success(`${r.from_cache ? "命中本地缓存" : "查询完成"} [${src}]，共 ${r.rows?.length ?? 0} 条`);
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
            两个来源可同时启用，也可只启一个。查询结果只进本地缓存（避免重复查询消耗积分），<b>不进资产库</b>；
            缓存中的资产默认不在任何扫描任务里，只有人工勾选 + 范围校验通过后才会导入。功能默认关闭。
          </p>

          {/* FOFA 一行 */}
          <div className="rounded-md border p-3 space-y-2">
            <div className="flex items-center gap-2">
              <Checkbox
                id="ext-fofa-enabled"
                checked={fofaEnabled}
                onCheckedChange={(c) => setFofaEnabled(Boolean(c))}
              />
              <Label htmlFor="ext-fofa-enabled" className="font-semibold cursor-pointer">启用 FOFA</Label>
              {status?.fofa?.set && <Badge variant="outline">Key 已配置</Badge>}
            </div>
            <div className="flex flex-wrap items-end gap-3 pl-6">
              <div className="space-y-1">
                <Label>FOFA 邮箱</Label>
                <Input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="账号邮箱" />
              </div>
              <div className="space-y-1">
                <Label>FOFA API Key</Label>
                <Input
                  type="password"
                  value={key}
                  onChange={(e) => setKey(e.target.value)}
                  placeholder={status?.fofa?.set ? "已配置（留空保留）" : "API Key"}
                />
              </div>
            </div>
          </div>

          {/* QUAKE 一行 */}
          <div className="rounded-md border p-3 space-y-2">
            <div className="flex items-center gap-2">
              <Checkbox
                id="ext-quake-enabled"
                checked={quakeEnabled}
                onCheckedChange={(c) => setQuakeEnabled(Boolean(c))}
              />
              <Label htmlFor="ext-quake-enabled" className="font-semibold cursor-pointer">启用 QUAKE（360）</Label>
              {status?.quake?.set && <Badge variant="outline">Token 已配置</Badge>}
            </div>
            <div className="flex flex-wrap items-end gap-3 pl-6">
              <div className="space-y-1">
                <Label>QUAKE Token</Label>
                <Input
                  type="password"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder={status?.quake?.set ? "已配置（留空保留）" : "X-QuakeToken"}
                />
              </div>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <Button onClick={() => void saveConfig()} disabled={busy || !status?.enabled}>保存配置</Button>
            {!status?.enabled && (
              <p className="text-amber-600 dark:text-amber-400 flex items-center gap-2 text-sm">
                <AlertTriangleIcon className="h-4 w-4" /> 功能当前关闭，请先点「开启功能」。
              </p>
            )}
          </div>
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
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={'如 domain="example.com" 或 body:"Admin"'}
              />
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

          {/* 预览来源（未带 task_id 时生效；带 task_id 以任务配置为准） */}
          <div className="flex flex-wrap items-center gap-4">
            <span className="text-muted-foreground text-xs">查询来源（预览时生效；带 task_id 时以任务配置为准）</span>
            <label className="flex items-center gap-1 text-xs cursor-pointer">
              <Checkbox checked={querySources.includes("fofa")} onCheckedChange={(c) => toggleSource("fofa", Boolean(c))} />
              FOFA
            </label>
            <label className="flex items-center gap-1 text-xs cursor-pointer">
              <Checkbox checked={querySources.includes("quake")} onCheckedChange={(c) => toggleSource("quake", Boolean(c))} />
              QUAKE
            </label>
          </div>

          {/* 查询语法参考 */}
          <div className="rounded-md border bg-muted/30 p-3 space-y-2">
            <p className="text-xs font-semibold">查询语法参考（点击填入）</p>
            <div className="flex flex-wrap gap-2">
              {QUERY_SNIPPETS.map((s) => (
                <button
                  key={s.label}
                  type="button"
                  className="border-input bg-background hover:bg-accent rounded-md border px-2 py-1 text-left text-xs"
                  title={s.hint}
                  onClick={() => setQuery(s.query)}
                >
                  <span className="font-medium">{s.label}：</span>
                  <code className="font-mono">{s.query}</code>
                </button>
              ))}
            </div>
            <p className="text-muted-foreground text-xs">
              这些查询基于已扫描/探测到的信息做关联发现（域名、证书、favicon、响应包特征）。
              QUAKE 用 <code className="font-mono">key:"值"</code>，FOFA 用 <code className="font-mono">key="值"</code>；
              FOFA 的 favicon 字段为 <code className="font-mono">icon_hash</code>。
              敏感词整串可能被平台拦截时，拆成多个条件用 <code className="font-mono">and</code> 连接。
            </p>
          </div>

          {note && <p className="text-muted-foreground text-xs">{note}</p>}
          {warnings.length > 0 && (
            <div className="text-amber-600 dark:text-amber-400 text-xs space-y-1">
              {warnings.map((w, i) => <p key={i}>⚠ {w}</p>)}
            </div>
          )}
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
                    <TableHead>来源</TableHead>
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
                    <TableRow key={`${r.source}-${r.ip}-${r.host}-${i}`}>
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
                      <TableCell>{r.source || "-"}</TableCell>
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
                  <TableHead>数据源组合</TableHead>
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
