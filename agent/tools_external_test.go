package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// 纯函数/回调单测：不发起任何外部 HTTP 请求，不发扫描/攻击 payload。

func callExternalSearch(t *testing.T, ctx context.Context, payload any) string {
	t.Helper()
	raw, _ := json.Marshal(payload)
	res, err := NewToolSet(nil, "test").externalSearch().Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("external_search Call error: %v", err)
	}
	return res.Flatten()
}

// 未注入回调（任务未启用外部探测）→ 安全降级为"未启用"，绝不查外部。
func TestExternalSearchDisabledWithoutCallback(t *testing.T) {
	out := callExternalSearch(t, context.Background(), map[string]any{"query": `domain:"*.lenovo.com"`})
	if !strings.Contains(out, "未启用") {
		t.Fatalf("expected fail-closed '未启用', got: %s", out)
	}
}

// 注入回调 → 正常返回，且带 in_scope 标注与"未入库"提示。
func TestExternalSearchWithCallback(t *testing.T) {
	called := false
	fn := ExternalSearchFn(func(ctx context.Context, query string, sources []string, limit int) (ExternalSearchResult, error) {
		called = true
		if query != `cert:"U-NAS"` {
			t.Errorf("query not forwarded: %q", query)
		}
		if limit != 50 {
			t.Errorf("default limit want 50, got %d", limit)
		}
		return ExternalSearchResult{
			Sources: []string{"fofa"}, Total: 2,
			Rows: []ExternalSearchReply{
				{Source: "fofa", IP: "10.103.224.105", Domain: "nas.lenovo.com", InScope: true},
				{Source: "fofa", IP: "10.119.158.84", InScope: false, Reason: "IP 越界"},
			},
		}, nil
	})
	ctx := WithExternalSearch(context.Background(), fn)
	out := callExternalSearch(t, ctx, map[string]any{"query": `cert:"U-NAS"`})
	if !called {
		t.Fatal("callback not invoked")
	}
	var got ExternalSearchResult
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal: %v\nraw: %s", err, out)
	}
	if len(got.Rows) != 2 || !got.Rows[0].InScope || got.Rows[1].InScope {
		t.Fatalf("in_scope annotation lost: %+v", got.Rows)
	}
	if !strings.Contains(got.Note, "未入库") {
		t.Errorf("safety note missing: %s", got.Note)
	}
}

// limit 上限裁剪到 100。
func TestExternalSearchLimitCap(t *testing.T) {
	var gotLimit int
	fn := ExternalSearchFn(func(ctx context.Context, query string, sources []string, limit int) (ExternalSearchResult, error) {
		gotLimit = limit
		return ExternalSearchResult{}, nil
	})
	ctx := WithExternalSearch(context.Background(), fn)
	callExternalSearch(t, ctx, map[string]any{"query": `body:"Admin"`, "limit": 999})
	if gotLimit != 100 {
		t.Fatalf("limit cap want 100, got %d", gotLimit)
	}
}

// 空 query 直接拒绝，不触发回调。
func TestExternalSearchEmptyQuery(t *testing.T) {
	called := false
	fn := ExternalSearchFn(func(ctx context.Context, query string, sources []string, limit int) (ExternalSearchResult, error) {
		called = true
		return ExternalSearchResult{}, nil
	})
	ctx := WithExternalSearch(context.Background(), fn)
	out := callExternalSearch(t, ctx, map[string]any{"query": "   "})
	if called {
		t.Fatal("callback should not be called for empty query")
	}
	if !strings.Contains(out, "不能为空") {
		t.Fatalf("expected empty-query error, got: %s", out)
	}
}
