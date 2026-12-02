package server

// 外部资产探测对接（FOFA / QUAKE）—— 默认关闭 + 范围闸门。
//
// 设计（严格遵循「外部发现的资产不得自动纳入扫描/渗透」）：
//  1. 总开关 external_discovery.enabled 默认 false；所有端点先过守卫，关闭即 403。
//  2. 凭据存 settings（fofa.email/fofa.key、quake.token），掩码回显沿用 notify 约定。
//  3. 查询=预览：候选资产逐条标注 in_scope（基于任务 task_scope 授权范围），
//     绝不自动入库。
//  4. 导入=需显式调用且带 task_id：逐条过 db.CheckDiscoveredInScope，
//     越界资产一律拒绝、不入库；只有确认在授权 IP/域名范围内的才写入资产图。
//  5. 查询走系统全局代理（GlobalProxy），不经 MITM 录制代理——它不是渗透目标。
//
// 与 agent 的 RoE / db 的 add_task_scope 闸门共用同一安全模型：
// 任务未登记范围时 fail-closed（空范围 → 全部拒绝）。

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

const (
	settingExternalEnabled = "external_discovery.enabled"     // 总开关（默认关闭）
	settingFofaEnabled     = "external_discovery.fofa_enabled" // FOFA 来源开关（默认关闭）
	settingQuakeEnabled    = "external_discovery.quake_enabled" // QUAKE 来源开关（默认关闭）
	settingExternalCacheTTL = "external_discovery.cache_ttl_seconds" // 缓存有效期，默认 24h
	settingFofaEmail        = "fofa.email"
	settingFofaKey          = "fofa.key"
	settingQuakeToken       = "quake.token"

	externalPreviewMax = 100
	externalMaxResults = 5000
	externalHTTPTimeout = 25 * time.Second

	fofaAPIBase = "https://fofa.info"
	quakeAPIBase = "https://quake.360.net"
)

// externalEnabled 报告外部资产探测是否开启。默认关闭——未设置一律 false。
// 这是用户要求的「默认关闭」总闸：即使凭据已配、代码完好，不开开关也不会对外查询。
func (s *Server) externalEnabled() bool {
	if s.m == nil || s.m.pg == nil {
		return false
	}
	return s.m.pg.GetBool(settingExternalEnabled, false)
}

// sourceEnabled 报告某个来源是否单独启用（默认关闭）。总开关开启后，
// 还需对应来源开关打开才会真正查询它——两个来源可同时启用，也可只开一个。
func (s *Server) sourceEnabled(source string) bool {
	if s.m == nil || s.m.pg == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "fofa":
		return s.m.pg.GetBool(settingFofaEnabled, false)
	case "quake":
		return s.m.pg.GetBool(settingQuakeEnabled, false)
	}
	return false
}

// enabledSources 返回当前已启用的来源列表（fofa/quake），顺序固定便于缓存键稳定。
// 总开关关闭时返回空列表。
func (s *Server) enabledSources() []string {
	if !s.externalEnabled() {
		return nil
	}
	var out []string
	if s.sourceEnabled("fofa") {
		out = append(out, "fofa")
	}
	if s.sourceEnabled("quake") {
		out = append(out, "quake")
	}
	return out
}

// externalGuard 是所有外部探测端点的第一道守卫：关闭时直接 403 返回 false。
func (s *Server) externalGuard(w http.ResponseWriter) bool {
	if !s.externalEnabled() {
		writeErr(w, http.StatusForbidden, "外部资产探测功能未开启（默认关闭）；请在系统设置打开 external_discovery.enabled")
		return false
	}
	return true
}

// externalCacheTTL 返回缓存有效期（秒），默认 24h；<=0 表示缓存永不刷新失效（仅手动删除）。
func (s *Server) externalCacheTTL() time.Duration {
	sec, err := strconv.Atoi(strings.TrimSpace(func() string {
		v, _, _ := s.m.pg.GetSetting(settingExternalCacheTTL)
		return v
	}()))
	if err != nil || sec < 0 {
		return 24 * time.Hour
	}
	if sec == 0 {
		return 0
	}
	return time.Duration(sec) * time.Second
}

// ---------- 候选资产（两套平台统一后的中间结构） ----------

type externalAsset struct {
	Source   string `json:"source,omitempty"` // 来源：fofa / quake（预览展示 + 去重辅助）
	Host     string `json:"host"`
	IP       string `json:"ip"`
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
	Domain   string `json:"domain"`
	Title    string `json:"title"`
}

// externalHTTPClient 走系统全局代理（空=直连），保持 TLS 校验。
func (s *Server) externalHTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
		Proxy: func(*http.Request) (*url.URL, error) {
			if s.m == nil {
				return nil, nil
			}
			p := s.m.GlobalProxy()
			if strings.TrimSpace(p) == "" {
				return nil, nil
			}
			return url.Parse(p)
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// ---------- FOFA ----------

type fofaSearchResp struct {
	Error   bool       `json:"error"`
	Errmsg  string     `json:"errmsg"`
	Size    int        `json:"size"`
	Results [][]string `json:"results"`
}

var fofaFields = []string{"host", "ip", "port", "protocol", "domain", "title"}

func fofaCreds(s *Server) (email, key string) {
	email, _, _ = s.m.pg.GetSetting(settingFofaEmail)
	key, _, _ = s.m.pg.GetSetting(settingFofaKey)
	return strings.TrimSpace(email), strings.TrimSpace(key)
}

func (s *Server) fofaSearch(ctx context.Context, email, key, query string, size, page int) (fofaSearchResp, error) {
	var out fofaSearchResp
	q := url.Values{}
	if email != "" {
		q.Set("email", email)
	}
	q.Set("key", key)
	q.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(query)))
	q.Set("fields", strings.Join(fofaFields, ","))
	q.Set("size", strconv.Itoa(size))
	q.Set("page", strconv.Itoa(page))
	u := fofaAPIBase + "/api/v1/search/all?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return out, err
	}
	resp, err := s.externalHTTPClient(externalHTTPTimeout).Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return out, fmt.Errorf("FOFA 认证失败（HTTP %d），请检查 email / key", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("FOFA 返回 HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, err
	}
	if out.Error {
		msg := out.Errmsg
		if msg == "" {
			msg = "FOFA 查询失败"
		}
		return out, fmt.Errorf("%s", msg)
	}
	return out, nil
}

func fofaRowsToAssets(results [][]string) []externalAsset {
	out := make([]externalAsset, 0, len(results))
	at := func(row []string, i int) string {
		if i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	for _, row := range results {
		out = append(out, externalAsset{
			Host: at(row, 0), IP: at(row, 1), Port: at(row, 2),
			Protocol: at(row, 3), Domain: at(row, 4), Title: at(row, 5),
		})
	}
	return out
}

// ---------- QUAKE ----------

type quakeSearchResp struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    []struct {
		IP       string `json:"ip"`
		Port     int    `json:"port"`
		Hostname string `json:"hostname"`
	} `json:"data"`
	Meta struct {
		Pagination struct {
			Count int `json:"count"`
			Total int `json:"total"`
		} `json:"pagination"`
	} `json:"meta"`
}

func quakeToken(s *Server) string {
	v, _, _ := s.m.pg.GetSetting(settingQuakeToken)
	return strings.TrimSpace(v)
}

func (s *Server) quakeSearch(ctx context.Context, token, query string, size, page int) (quakeSearchResp, int, error) {
	var out quakeSearchResp
	// quake_service 分页用 start（起始下标），不是页码。
	start := page * size
	body := map[string]any{
		"query": query, "start": start, "size": size, "ignore_cache": false,
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, quakeAPIBase+"/api/v3/search/quake_service", bytes.NewReader(raw))
	if err != nil {
		return out, 0, err
	}
	req.Header.Set("X-QuakeToken", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.externalHTTPClient(externalHTTPTimeout).Do(req)
	if err != nil {
		return out, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return out, 0, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return out, 0, fmt.Errorf("QUAKE 认证失败（HTTP 401），请检查 token")
	}
	if resp.StatusCode != http.StatusOK {
		return out, 0, fmt.Errorf("QUAKE 返回 HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, 0, fmt.Errorf("QUAKE 返回非 JSON（可能是登录页/HTML）: %v", err)
	}
	if out.Code != 0 {
		return out, 0, fmt.Errorf("QUAKE 查询失败(code=%d): %s", out.Code, out.Message)
	}
	return out, out.Meta.Pagination.Total, nil
}

func quakeRowsToAssets(resp quakeSearchResp) []externalAsset {
	out := make([]externalAsset, 0, len(resp.Data))
	for _, r := range resp.Data {
		out = append(out, externalAsset{
			Host: r.Hostname, IP: r.IP,
			Port: strconv.Itoa(r.Port), Domain: r.Hostname,
		})
	}
	return out
}

// ---------- 任务授权范围 → db.AuthorizedScope ----------

// taskAuthorizedScope 把任务 task_scope 行归一化为范围闸门输入。
// 只有 ip/cidr（→ IPNets）与 root_domain/subdomain（→ Domains）参与判定；
// company/icp/keyword 无直接 host 值，不纳入（fail-closed：宁可少放）。
func (s *Server) taskAuthorizedScope(taskID int64) (db.AuthorizedScope, error) {
	var scope db.AuthorizedScope
	rows, err := s.m.pg.Assets().ListTaskScope(taskID)
	if err != nil {
		return scope, err
	}
	for _, r := range rows {
		switch r.Kind {
		case "ip", "cidr":
			if r.Net != "" {
				if _, n, e := net.ParseCIDR(r.Net); e == nil {
					scope.IPNets = append(scope.IPNets, n)
				}
			}
		case "root_domain", "subdomain":
			if d := strings.ToLower(strings.Trim(strings.TrimSpace(r.Domain), ".")); d != "" {
				scope.Domains = append(scope.Domains, d)
			}
		}
	}
	return scope, nil
}

// ---------- 端点 ----------

// GET /api/sync/external/status —— 总开关 + 两个来源各自的启用/凭据状态。
func (s *Server) syncExternalStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	email, key := fofaCreds(s)
	resp := map[string]any{
		"enabled": s.externalEnabled(),
		"fofa": map[string]any{
			"enabled": s.sourceEnabled("fofa"),
			"email":   email,
			"set":     key != "",
		},
		"quake": map[string]any{
			"enabled": s.sourceEnabled("quake"),
			"set":     quakeToken(s) != "",
		},
		"enabled_sources": s.enabledSources(),
	}
	writeJSON(w, 200, resp)
}

// POST /api/sync/external/config —— 开关 / provider / 凭据。
// key/token 留空或掩码 = 保留原值（不回显明文）。
func (s *Server) syncExternalConfig(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var body struct {
		Enabled      *bool  `json:"enabled"`       // 总开关（兼容旧前端）
		FofaEnabled  *bool  `json:"fofa_enabled"`  // FOFA 来源开关
		QuakeEnabled *bool  `json:"quake_enabled"` // QUAKE 来源开关
		Email        string `json:"email"`
		Key          string `json:"key"`
		Token        string `json:"token"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	var saveErr error
	setBool := func(k string, v *bool) {
		if saveErr == nil && v != nil {
			saveErr = s.m.pg.SetBool(k, *v)
		}
	}
	setStr := func(k, v string) {
		if saveErr == nil {
			saveErr = s.m.pg.SetSetting(k, v)
		}
	}
	setBool(settingExternalEnabled, body.Enabled)
	setBool(settingFofaEnabled, body.FofaEnabled)
	setBool(settingQuakeEnabled, body.QuakeEnabled)
	if e := strings.TrimSpace(body.Email); e != "" {
		setStr(settingFofaEmail, e)
	}
	// key/token：空或掩码 = 保留原值，不回显明文。
	if k := strings.TrimSpace(body.Key); k != "" && !notify.IsMasked(k) {
		setStr(settingFofaKey, k)
	}
	if t := strings.TrimSpace(body.Token); t != "" && !notify.IsMasked(t) {
		setStr(settingQuakeToken, t)
	}
	if saveErr != nil {
		writeErr(w, 500, saveErr.Error())
		return
	}
	s.syncExternalStatus(w, r)
}

// externalQuery 查询单个来源：绝不入库，只返回候选资产。
func (s *Server) externalQuery(ctx context.Context, provider, query string, size, page int) (assets []externalAsset, total int, err error) {
	switch provider {
	case "quake":
		tok := quakeToken(s)
		if tok == "" {
			return nil, 0, fmt.Errorf("未配置 QUAKE token")
		}
		resp, total, e := s.quakeSearch(ctx, tok, query, size, page)
		if e != nil {
			return nil, 0, e
		}
		got := quakeRowsToAssets(resp)
		for i := range got {
			got[i].Source = "quake"
		}
		return got, total, nil
	case "fofa":
		email, key := fofaCreds(s)
		if key == "" {
			return nil, 0, fmt.Errorf("未配置 FOFA key")
		}
		resp, e := s.fofaSearch(ctx, email, key, query, size, page)
		if e != nil {
			return nil, 0, e
		}
		got := fofaRowsToAssets(resp.Results)
		for i := range got {
			got[i].Source = "fofa"
		}
		return got, resp.Size, nil
	default:
		return nil, 0, fmt.Errorf("未知来源: %s", provider)
	}
}

// externalQueryMany 聚合查询多个来源，按 (ip,host) 去重，汇总各来源 total。
// 单个来源失败不阻断其它来源，错误随 warnings 返回，便于 UI 显示。
func (s *Server) externalQueryMany(ctx context.Context, sources []string, query string, size, page int) (assets []externalAsset, total int, warnings []string) {
	seen := map[string]bool{}
	for _, src := range sources {
		got, t, e := s.externalQuery(ctx, src, query, size, page)
		if e != nil {
			warnings = append(warnings, src+": "+e.Error())
			continue
		}
		total += t
		for _, a := range got {
			key := a.IP + "|" + a.Host + "|" + a.Domain
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			assets = append(assets, a)
		}
	}
	if len(assets) == 0 && len(warnings) == len(sources) && len(sources) > 0 {
		warnings = append(warnings, "所有来源查询均失败")
	}
	return assets, total, warnings
}

// resolveQuerySources 决定本次查询用哪些来源。优先级：
//  1. 带 task_id → 读任务的 ExternalSources（且任务必须启用外部探测）；
//  2. 请求显式 sources → 用它（仅保留 fofa/quake）；
//  3. 否则 → 全局已启用的来源。
// 最终还会与「全局来源开关」取交集：全局关闭的来源不参与（双重门控）。
func (s *Server) resolveQuerySources(taskID int64, reqSources []string) ([]string, string, error) {
	var candidates []string
	if taskID > 0 {
		t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
		if !ok || t == nil {
			return nil, "", fmt.Errorf("任务不存在")
		}
		if !t.ExternalDiscoveryEnabled {
			return nil, "", fmt.Errorf("该任务未启用外部资产探测（创建任务时需勾选）")
		}
		candidates = splitSources(t.ExternalSources)
		if len(candidates) == 0 {
			return nil, "", fmt.Errorf("该任务启用了外部探测但未选择任何来源（FOFA/QUAKE）")
		}
	} else if len(reqSources) > 0 {
		candidates = splitSources(strings.Join(reqSources, ","))
	} else {
		candidates = s.enabledSources()
	}
	// 与全局来源开关取交集（双重门控）。
	var out []string
	for _, c := range candidates {
		if s.sourceEnabled(c) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, "", fmt.Errorf("没有可用的外部来源：请确认任务已勾选来源、且该来源在全局配置中已启用")
	}
	return out, cacheKeyForSources(out), nil
}

// splitSources 解析逗号分隔的来源串，去重、排序、白名单。
func splitSources(s string) []string {
	seen := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		v := strings.ToLower(strings.TrimSpace(p))
		if v == "fofa" || v == "quake" {
			seen[v] = true
		}
	}
	var out []string
	if seen["fofa"] {
		out = append(out, "fofa")
	}
	if seen["quake"] {
		out = append(out, "quake")
	}
	return out
}

// cacheKeyForSources 生成含来源组合的缓存键（fofa+quake 固定顺序）。
func cacheKeyForSources(sources []string) string {
	return strings.Join(sources, "+")
}

// POST /api/sync/external/query —— 预览（不写库）。带 task_id 时按任务勾选来源查询并标注 in_scope。
func (s *Server) syncExternalQuery(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil || !s.externalGuard(w) {
		return
	}
	var body struct {
		Query   string   `json:"query"`
		Size    int      `json:"size"`
		Page    int      `json:"page"`
		TaskID  int64    `json:"task_id"`
		Sources []string `json:"sources"` // 未带 task_id 时可显式指定来源；带 task_id 时以任务配置为准
		Refresh bool     `json:"refresh"` // true=强制回源刷新（会重新消耗积分）
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	query := strings.TrimSpace(body.Query)
	if query == "" {
		writeErr(w, 400, "query 不能为空")
		return
	}
	// 决定实际查询来源（任务级勾选 ∩ 全局启用）。
	sources, provider, err := s.resolveQuerySources(body.TaskID, body.Sources)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 缓存键含来源组合 + 查询语法，不含 page/size —— 同一 query 的后续分页也复用缓存。
	cacheKey := query

	// ① 先查本地缓存（不消耗外部 API 积分）。命中且未过期 → 直接返回。
	fromCache := false
	cacheWriteErr := ""
	var warnings []string
	var assets []externalAsset
	var total int
	if !body.Refresh {
		if entry, e := s.m.pg.GetExternalCache(provider, cacheKey); e == nil && entry != nil {
			fresh := s.externalCacheTTL() == 0 || time.Since(entry.RefreshedAt) < s.externalCacheTTL()
			if fresh {
				fromCache = true
				total = entry.Total
				for _, raw := range entry.Rows {
					var a externalAsset
					if json.Unmarshal(raw, &a) == nil {
						assets = append(assets, a)
					}
				}
				_ = s.m.pg.TouchExternalCache(entry.ID) // 记录省下的调用次数
			}
		}
	}

	// ② 缓存未命中 / 过期 / 强制刷新 → 回源查询，结果写缓存（仍不进资产库）。
	if !fromCache {
		size := body.Size
		if size <= 0 || size > externalPreviewMax {
			size = externalPreviewMax
		}
		page := body.Page
		if page < 1 {
			page = 1
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		assets, total, warnings = s.externalQueryMany(ctx, sources, query, size, page)
		raws := make([]json.RawMessage, 0, len(assets))
		for _, a := range assets {
			if raw, e := json.Marshal(a); e == nil {
				raws = append(raws, raw)
			}
		}
		if _, e := s.m.pg.PutExternalCache(provider, cacheKey, total, raws); e != nil {
			cacheWriteErr = "本地缓存写入失败: " + e.Error()
		}
	}
	// 范围标注：给了 task_id 就按任务授权范围判定；没给则一律不判定（提示需带 task_id）。
	var scope db.AuthorizedScope
	hasScope := false
	if body.TaskID > 0 {
		scope, err = s.taskAuthorizedScope(body.TaskID)
		if err != nil {
			writeErr(w, 500, "读取任务授权范围失败: "+err.Error())
			return
		}
		hasScope = true
	}
	type row struct {
		externalAsset
		InScope bool   `json:"in_scope"`
		Reason  string `json:"reason,omitempty"`
	}
	rows := make([]row, 0, len(assets))
	for _, a := range assets {
		rr := row{externalAsset: a}
		if hasScope {
			v := db.CheckDiscoveredInScope(db.DiscoveredAsset{Host: a.Host, IP: a.IP, Domain: a.Domain}, scope)
			rr.InScope, rr.Reason = v.InScope, v.Reason
		}
		rows = append(rows, rr)
	}
	cacheNote := "结果已存本地缓存（不进资产库），重复查询不再消耗积分；force refresh 会重新调用外部 API"
	if fromCache {
		cacheNote = "命中本地缓存（未调用外部 API，未消耗积分）"
	}
	if cacheWriteErr != "" {
		cacheNote += "；" + cacheWriteErr
	}
	writeJSON(w, 200, map[string]any{
		"sources": sources, "total": total, "rows": rows,
		"scope_checked": hasScope, "from_cache": fromCache,
		"warnings": warnings,
		"note":     cacheNote + "；仅人工确认 + 范围校验通过的资产才会入库/加入任务",
	})
}

// GET /api/sync/external/cache —— 列出本地缓存的查询（供 UI 查看/清理）。
func (s *Server) syncExternalCacheList(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil || !s.externalGuard(w) {
		return
	}
	entries, err := s.m.pg.ListExternalCache()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"entries": entries})
}

// DELETE /api/sync/external/cache/{id} —— 删除一条缓存。
func (s *Server) syncExternalCacheDelete(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil || !s.externalGuard(w) {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad cache id")
		return
	}
	if err := s.m.pg.DeleteExternalCache(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/sync/external/import —— 导入（写库）。逐条过范围闸门，越界拒绝。
// 必须带 task_id 与在范围内确认 confirm_in_scope=true；否则一律拒绝。
func (s *Server) syncExternalImport(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil || !s.externalGuard(w) {
		return
	}
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var body struct {
		TaskID          int64          `json:"task_id"`
		ConfirmInScope  bool           `json:"confirm_in_scope"`
		AddToTaskScope  bool           `json:"add_to_task_scope"` // 显式：确认后是否加入该任务的扫描范围（默认 false）
		Assets          []externalAsset `json:"assets"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if body.TaskID <= 0 {
		writeErr(w, 400, "task_id 必填：外部资产必须落到具体任务才能做范围校验")
		return
	}
	if !body.ConfirmInScope {
		writeErr(w, 400, "confirm_in_scope 必须为 true：需显式确认仅导入授权范围内的资产")
		return
	}
	scope, err := s.taskAuthorizedScope(body.TaskID)
	if err != nil {
		writeErr(w, 500, "读取任务授权范围失败: "+err.Error())
		return
	}
	if scope.Empty() {
		writeErr(w, 400, "任务未登记任何授权 IP/域名范围（fail-closed）：请先在任务范围里添加授权资产，再导入外部探测结果")
		return
	}
	imported, rejected, scoped := 0, 0, 0
	var details []map[string]any
	for _, a := range body.Assets {
		v := db.CheckDiscoveredInScope(db.DiscoveredAsset{Host: a.Host, IP: a.IP, Domain: a.Domain}, scope)
		label := a.Host
		if label == "" {
			label = a.IP
		}
		if !v.InScope {
			rejected++
			details = append(details, map[string]any{"asset": label, "in_scope": false, "reason": v.Reason})
			continue
		}
		// 在范围内：写入资产图（只作为资产登记）。
		if e := externalUpsertAsset(as, a); e != "" {
			rejected++
			details = append(details, map[string]any{"asset": label, "in_scope": true, "reason": "入库失败: " + e})
			continue
		}
		imported++
		// 可选：仅当操作者显式要求时，才把已核实的资产登记进该任务的扫描范围。
		// source="manual" 表示人工确认（agent 无法自行走到这条路径）。
		added := false
		if body.AddToTaskScope {
			added = externalAddScope(s, as, body.TaskID, a)
			if added {
				scoped++
			}
		}
		details = append(details, map[string]any{"asset": label, "in_scope": true, "added_to_task_scope": added})
	}
	note := "仅 in_scope 资产入库；默认不加入任务扫描范围，需显式 add_to_task_scope=true 且人工确认"
	if body.AddToTaskScope {
		note = fmt.Sprintf("已将 %d 条核实资产登记进任务扫描范围（人工确认，source=manual）；其余仅入库不扫描", scoped)
	}
	writeJSON(w, 200, map[string]any{
		"imported": imported, "rejected": rejected, "scoped": scoped, "details": details,
		"note": note,
	})
}

// externalAddScope 把一条已过范围闸门的资产登记进任务扫描范围（人工确认路径）。
// 只登记 IP / 域名（不登记端口/host:port），并按其类型选 kind。返回是否实际新增。
func externalAddScope(s *Server, as *db.AssetStore, taskID int64, a externalAsset) bool {
	ip := strings.TrimSpace(a.IP)
	if net.ParseIP(ip) != nil {
		_, err := as.AddAgentScope(taskID, "ip", ip, "外部探测人工确认导入（FOFA/QUAKE）", "manual")
		return err == nil
	}
	dom := strings.TrimSpace(a.Domain)
	if dom == "" {
		dom = strings.TrimSpace(a.Host)
	}
	if dom != "" && net.ParseIP(dom) == nil {
		// 用根域作为登记范围，避免把每个子域都变成一条 scope 行。
		if root, _ := db.RootDomain(dom); root != "" {
			dom = root
		}
		_, err := as.AddAgentScope(taskID, "root_domain", dom, "外部探测人工确认导入（FOFA/QUAKE）", "manual")
		return err == nil
	}
	return false
}

// externalUpsertAsset 把一条范围内候选资产写入资产图（幂等）。返回非空错误串表示失败。
func externalUpsertAsset(as *db.AssetStore, a externalAsset) string {
	ip := strings.TrimSpace(a.IP)
	host := strings.TrimSpace(a.Host)
	domain := strings.TrimSpace(a.Domain)
	if net.ParseIP(ip) != nil {
		bound := []string(nil)
		if d := strings.TrimSpace(domain); d != "" {
			bound = []string{d}
		}
		if _, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: bound}); err != nil {
			return "IP " + ip + ": " + err.Error()
		}
	}
	// 域名：根域 + 子域（host 与根域不同且非 IP 时）。
	if domain != "" && net.ParseIP(domain) == nil {
		if _, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain}); err != nil {
			return "域名 " + domain + ": " + err.Error()
		}
	}
	if host != "" && host != domain && net.ParseIP(host) == nil {
		if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: host}); err != nil {
			return "子域 " + host + ": " + err.Error()
		}
	}
	return ""
}
