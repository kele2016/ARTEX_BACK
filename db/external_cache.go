package db

// 外部资产探测缓存的持久化。查询结果只落这张表，与 assets 资产库完全隔离：
// 缓存行对扫描/渗透任务不可见，必须经人工确认 + 范围闸门才会写进资产库。

import (
	"database/sql"
	"encoding/json"
	"time"
)

// ExternalCacheEntry 是一条缓存的 FOFA/QUAKE 查询结果。
type ExternalCacheEntry struct {
	ID        int64     `json:"id"`
	Provider  string    `json:"provider"`
	Query     string    `json:"query"`
	Total     int       `json:"total"`
	Rows      []json.RawMessage `json:"rows"`
	HitCount  int       `json:"hit_count"`
	CreatedAt time.Time `json:"created_at"`
	RefreshedAt time.Time `json:"refreshed_at"`
}

// GetExternalCache 按 (provider, query) 取缓存。未命中返回 nil。
func (d *DB) GetExternalCache(provider, query string) (*ExternalCacheEntry, error) {
	var e ExternalCacheEntry
	var raw []byte
	err := d.QueryRow(`SELECT id, provider, query, total, rows_json::text, hit_count, created_at, refreshed_at
FROM external_discovery_cache WHERE provider=$1 AND query=$2`, provider, query).
		Scan(&e.ID, &e.Provider, &e.Query, &e.Total, &raw, &e.HitCount, &e.CreatedAt, &e.RefreshedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(raw, &e.Rows)
	if e.Rows == nil {
		e.Rows = []json.RawMessage{}
	}
	return &e, nil
}

// PutExternalCache upsert 一条查询结果并刷新时间。返回缓存 id。
func (d *DB) PutExternalCache(provider, query string, total int, rows []json.RawMessage) (int64, error) {
	if rows == nil {
		rows = []json.RawMessage{}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return 0, err
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO external_discovery_cache(provider, query, total, rows_json, refreshed_at)
VALUES ($1,$2,$3,$4::jsonb, now())
ON CONFLICT (provider, query) DO UPDATE SET
    total=EXCLUDED.total,
    rows_json=EXCLUDED.rows_json,
    refreshed_at=now()
RETURNING id`, provider, query, total, string(raw)).Scan(&id)
	return id, err
}

// TouchExternalCache 命中缓存时 +1 命中计数（省下的外部 API 调用次数可观测）。
func (d *DB) TouchExternalCache(id int64) error {
	_, err := d.Exec(`UPDATE external_discovery_cache SET hit_count=hit_count+1 WHERE id=$1`, id)
	return err
}

// ListExternalCache 列出所有缓存（ newest-first），供 UI 查看已缓存的查询。
func (d *DB) ListExternalCache() ([]ExternalCacheEntry, error) {
	rows, err := d.Query(`SELECT id, provider, query, total, hit_count, created_at, refreshed_at
FROM external_discovery_cache ORDER BY refreshed_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExternalCacheEntry{}
	for rows.Next() {
		var e ExternalCacheEntry
		if err := rows.Scan(&e.ID, &e.Provider, &e.Query, &e.Total, &e.HitCount, &e.CreatedAt, &e.RefreshedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteExternalCache 删除一条缓存（不含任何资产库副作用）。
func (d *DB) DeleteExternalCache(id int64) error {
	_, err := d.Exec(`DELETE FROM external_discovery_cache WHERE id=$1`, id)
	return err
}

// DeleteStaleExternalCache 删除超过 ttl 未刷新的缓存行，返回删除条数。
func (d *DB) DeleteStaleExternalCache(ttl time.Duration) (int64, error) {
	res, err := d.Exec(`DELETE FROM external_discovery_cache WHERE refreshed_at < now() - ($1 * interval '1 second')`,
		int64(ttl.Seconds()))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
