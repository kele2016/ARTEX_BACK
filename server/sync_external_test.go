package server

// 外部资产探测对接的纯函数单测：响应解析 + 默认关闭语义。
// 不发起任何 HTTP 请求，不对外发包。

import (
	"encoding/json"
	"testing"
)

func TestFofaRowsToAssets(t *testing.T) {
	rows := [][]string{
		{"https://www.target.com:443", "10.103.224.105", "443", "https", "target.com", "Target Login"},
		{"10.119.158.84:8080", "10.119.158.84", "8080", "http", "", "Admin"},
		{"short", "bad-ip"}, // 缺字段不 panic
	}
	got := fofaRowsToAssets(rows)
	if len(got) != 3 {
		t.Fatalf("want 3 assets, got %d", len(got))
	}
	if got[0].IP != "10.103.224.105" || got[0].Domain != "target.com" || got[0].Title != "Target Login" {
		t.Errorf("row0 mismatch: %+v", got[0])
	}
	if got[1].IP != "10.119.158.84" {
		t.Errorf("row1 ip mismatch: %+v", got[1])
	}
	if got[2].Host != "short" {
		t.Errorf("row2 short should not panic: %+v", got[2])
	}
}

func TestQuakeRowsToAssets(t *testing.T) {
	raw := `{"code":0,"message":"","data":[{"ip":"10.103.224.105","port":443,"hostname":"www.target.com"},{"ip":"10.98.112.242","port":8080,"hostname":""}],"meta":{"pagination":{"count":2,"total":128}}}`
	var resp quakeSearchResp
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Code != 0 || resp.Meta.Pagination.Total != 128 {
		t.Fatalf("parse mismatch: %+v", resp)
	}
	got := quakeRowsToAssets(resp)
	if len(got) != 2 {
		t.Fatalf("want 2, got %d", len(got))
	}
	if got[0].IP != "10.103.224.105" || got[0].Port != "443" || got[0].Domain != "www.target.com" {
		t.Errorf("quake row0 mismatch: %+v", got[0])
	}
	if got[1].Port != "8080" || got[1].Domain != "" {
		t.Errorf("quake row1 mismatch: %+v", got[1])
	}
}

func TestFofaSearchRespError(t *testing.T) {
	raw := `{"error":true,"errmsg":"Invalid API key"}`
	var resp fofaSearchResp
	_ = json.Unmarshal([]byte(raw), &resp)
	if !resp.Error || resp.Errmsg != "Invalid API key" {
		t.Errorf("fofa error parse mismatch: %+v", resp)
	}
}
