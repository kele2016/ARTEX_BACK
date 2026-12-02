package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// ExternalSearchReply is one candidate asset returned by the host-side external
// discovery callback (FOFA / QUAKE). InScope is computed by the host against the
// task's authorized scope — the agent never decides scope itself.
type ExternalSearchReply struct {
	Source   string `json:"source,omitempty"`
	Host     string `json:"host,omitempty"`
	IP       string `json:"ip,omitempty"`
	Port     string `json:"port,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Title    string `json:"title,omitempty"`
	InScope  bool   `json:"in_scope"`
	Reason   string `json:"reason,omitempty"`
}

// ExternalSearchResult is the full reply the callback returns for one query.
type ExternalSearchResult struct {
	Sources      []string             `json:"sources"`
	Total        int                  `json:"total"`
	Rows         []ExternalSearchReply `json:"rows"`
	ScopeChecked bool                 `json:"scope_checked"`
	FromCache    bool                 `json:"from_cache"`
	Warnings     []string             `json:"warnings,omitempty"`
	Note         string               `json:"note,omitempty"`
}

// ExternalSearchFn is the host-injected query capability. It is injected ONLY
// for tasks that opted into external discovery; when absent the tool degrades
// to a clear "not enabled" message (fail-closed). The callback (in package
// server) performs scope checks and never writes to the asset graph nor widens
// task scope — results are intelligence only.
//
// Keeping this as a callback avoids agent → server import cycles: the agent
// layer knows only this signature, the server layer owns FOFA/QUAKE credentials
// and the scope gate.
type ExternalSearchFn func(ctx context.Context, query string, sources []string, limit int) (ExternalSearchResult, error)

type externalSearchKey struct{}

// WithExternalSearch attaches a task's external-discovery callback to ctx.
func WithExternalSearch(ctx context.Context, fn ExternalSearchFn) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, externalSearchKey{}, fn)
}

func externalSearchFrom(ctx context.Context) ExternalSearchFn {
	if v, ok := ctx.Value(externalSearchKey{}).(ExternalSearchFn); ok {
		return v
	}
	return nil
}

// externalSearch is a READ-ONLY intelligence tool. It never persists anything:
// results are candidates annotated with in_scope, and the human must confirm +
// pass the range gate (in the sync panel) before anything enters the asset graph
// or the task's scan scope.
func (t *ToolSet) externalSearch() actool.CoreTool {
	return readTool(
		"external_search",
		"在【本任务已启用外部资产探测】时，用外部平台（FOFA / QUAKE）按语法做关联查询，"+
			"获取更多主机/域名线索。仅返回情报候选，逐条标注 in_scope（是否在任务授权范围内）；"+
			"不会自动入库、不会加入扫描范围。要纳入扫描须在界面人工确认 + 范围校验。\n"+
			"语法基于已探测到的信息做关联：domain:\"*.example.com\"、cert:\"*.example.com\"、"+
			"cert:\"产品型号\"、favicon:\"hash\"、body:\"Admin\"、以及组合 "+
			"domain:\"*.example.com\" and favicon:\"hash\"。敏感词可能被平台拦截时拆成 "+
			"body:\"发\" and body:\"票\"。FOFA 用 key=\"值\"（favicon 字段为 icon_hash），"+
			"QUAKE 用 key:\"值\"。\n"+
			"入参 query 必填；sources 可选（fofa/quake，留空=任务已启用的全部来源）；limit 默认 50，上限 100。",
		obj(map[string]any{
			"query":   str("外部平台原生查询语法，必填（基于已扫描/探测到的域名、证书、favicon、响应包特征等构造）"),
			"sources": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"fofa", "quake"}}, "description": "可选：指定查询来源；留空=任务已启用的全部来源"},
			"limit":   intp("返回条数上限（默认 50，上限 100）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			fn := externalSearchFrom(ctx)
			if fn == nil {
				return actool.Errorf("external_search 未启用：当前任务未开启外部资产探测，或该功能未在服务端配置。请在新建任务时勾选「启用外部资产探测」并在系统设置启用对应来源。"), nil
			}
			var a struct {
				Query   string   `json:"query"`
				Sources []string `json:"sources"`
				Limit   int      `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			query := strings.TrimSpace(a.Query)
			if query == "" {
				return actool.Errorf("query 不能为空"), nil
			}
			if a.Limit <= 0 {
				a.Limit = 50
			}
			if a.Limit > 100 {
				a.Limit = 100
			}
			res, err := fn(ctx, query, a.Sources, a.Limit)
			if err != nil {
				return actool.Errorf("外部探测查询失败: " + err.Error()), nil
			}
			res.Note = "仅为情报候选，未入库、未加入扫描范围；须人工确认 + 范围校验才会纳入。 " + res.Note
			return jsonResult(res)
		},
	)
}
