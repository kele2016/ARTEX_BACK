package server

// agent_external.go 把外部资产探测能力以回调形式注入 agent 的 external_search 工具。
//
// 安全模型（与 /api/sync/external/* 端点共用同一套闸门）：
//  1. 只有任务创建时勾选了 external_discovery_enabled 才会注入回调；未勾选的
//     任务 ctx 里没有回调，工具直接返回"未启用"（fail-closed）。
//  2. 查询来源 = 任务勾选的来源 ∩ 全局已启用来源（双重门控）。
//  3. 结果逐条按任务授权范围标注 in_scope；只作为情报返回，绝不入库、绝不
//     加入 task_scope。要纳入扫描仍需在界面人工确认 + 范围校验。
//  4. 查询结果进本地缓存（省积分），与手动查询共用缓存表。

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// makeExternalSearchFn 构造注入 Manager 的回调。捕获 *Server 以复用查询与范围闸门。
func (s *Server) makeExternalSearchFn() agent.ExternalSearchFn {
	return func(ctx context.Context, query string, reqSources []string, limit int) (agent.ExternalSearchResult, error) {
		out := agent.ExternalSearchResult{}
		ri := agent.RunInfoFrom(ctx)
		if ri.TaskID <= 0 {
			return out, fmt.Errorf("外部探测只能在任务上下文中调用")
		}
		// resolveQuerySources 已做：任务必须启用外部探测 + 任务来源 ∩ 全局来源。
		sources, _, err := s.resolveQuerySources(ri.TaskID, reqSources)
		if err != nil {
			return out, err
		}
		out.Sources = sources

		// 缓存键含来源组合 + query（与手动查询一致，复用缓存）。
		provider := cacheKeyForSources(sources)
		fromCache := false
		var warnings []string
		var assets []externalAsset
		var total int
		if entry, e := s.m.pg.GetExternalCache(provider, query); e == nil && entry != nil {
			ttl := s.externalCacheTTL()
			if ttl == 0 || time.Since(entry.RefreshedAt) < ttl {
				fromCache = true
				total = entry.Total
				for _, raw := range entry.Rows {
					var a externalAsset
					if json.Unmarshal(raw, &a) == nil {
						assets = append(assets, a)
					}
				}
				_ = s.m.pg.TouchExternalCache(entry.ID)
			}
		}
		if !fromCache {
			size := limit
			if size <= 0 || size > externalPreviewMax {
				size = externalPreviewMax
			}
			qctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			defer cancel()
			assets, total, warnings = s.externalQueryMany(qctx, sources, query, size, 1)
			raws := make([]json.RawMessage, 0, len(assets))
			for _, a := range assets {
				if raw, e := json.Marshal(a); e == nil {
					raws = append(raws, raw)
				}
			}
			if _, e := s.m.pg.PutExternalCache(provider, query, total, raws); e != nil {
				warnings = append(warnings, "本地缓存写入失败: "+e.Error())
			}
		}
		out.Total, out.FromCache, out.Warnings = total, fromCache, warnings

		// 范围标注：按任务授权范围逐条判定（fail-closed：空范围 → 全部越界）。
		scope, err := s.taskAuthorizedScope(ri.TaskID)
		if err != nil {
			return out, fmt.Errorf("读取任务授权范围失败: %w", err)
		}
		out.ScopeChecked = true
		seen := map[string]bool{}
		for _, a := range assets {
			key := a.Source + "|" + a.IP + "|" + a.Host + "|" + a.Domain
			if seen[key] {
				continue
			}
			seen[key] = true
			v := db.CheckDiscoveredInScope(db.DiscoveredAsset{Host: a.Host, IP: a.IP, Domain: a.Domain}, scope)
			out.Rows = append(out.Rows, agent.ExternalSearchReply{
				Source: a.Source, Host: a.Host, IP: a.IP, Port: a.Port,
				Domain: a.Domain, Title: a.Title, InScope: v.InScope, Reason: v.Reason,
			})
		}
		out.Note = "查询结果仅为情报候选，逐条标注 in_scope；未入库、未加入扫描范围。如需纳入请走界面人工确认。"
		return out, nil
	}
}
