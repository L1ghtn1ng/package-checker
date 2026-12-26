package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// osvCacheTTL is how long an answer is used without asking osv.dev again. It is
// shorter than the Socket feed's so that new reports are picked up sooner.
const osvCacheTTL = 6 * time.Hour

// osvCacheMaxAge is how long an expired answer may still stand in for osv.dev
// when it cannot be reached. Older answers are dropped from the cache.
const osvCacheMaxAge = 7 * 24 * time.Hour

// osvCache remembers osv.dev answers, including that a package had no reports.
type osvCache struct {
	Queries map[string]cachedOSVQuery  `json:"queries"`
	Records map[string]cachedOSVRecord `json:"records"`

	now     time.Time
	changed bool
}

type cachedOSVQuery struct {
	FetchedAt time.Time `json:"fetched_at"`
	IDs       []string  `json:"ids,omitempty"`
}

type cachedOSVRecord struct {
	FetchedAt time.Time `json:"fetched_at"`
	Record    osvRecord `json:"record"`
}

// osvCachePath places the osv.dev cache beside the Socket feed cache.
func osvCachePath(feedCachePath string) string {
	extension := filepath.Ext(feedCachePath)
	return strings.TrimSuffix(feedCachePath, extension) + "-osv" + extension
}

// loadOSVCache reads the cache, starting empty when it is missing or unreadable.
func loadOSVCache(path string, now time.Time) *osvCache {
	cache := &osvCache{}
	// path is derived from the user-selected or default feed cache path.
	if data, err := os.ReadFile(path); err != nil || json.Unmarshal(data, cache) != nil { //nolint:gosec
		cache = &osvCache{}
	}
	if cache.Queries == nil {
		cache.Queries = map[string]cachedOSVQuery{}
	}
	if cache.Records == nil {
		cache.Records = map[string]cachedOSVRecord{}
	}
	cache.now = now
	return cache
}

func (c *osvCache) save(path string) error {
	if !c.changed {
		return nil
	}
	for key, entry := range c.Queries {
		if !c.within(entry.FetchedAt, osvCacheMaxAge) {
			delete(c.Queries, key)
		}
	}
	for id, entry := range c.Records {
		if !c.within(entry.FetchedAt, osvCacheMaxAge) {
			delete(c.Records, id)
		}
	}
	return writeCacheFile(path, c)
}

// within rejects future timestamps so a clock change cannot pin an old answer.
func (c *osvCache) within(fetchedAt time.Time, limit time.Duration) bool {
	age := c.now.Sub(fetchedAt)
	return age >= 0 && age < limit
}

func (c *osvCache) query(query osvQuery, limit time.Duration) ([]string, bool) {
	entry, ok := c.Queries[osvCacheKey(query)]
	if !ok || !c.within(entry.FetchedAt, limit) {
		return nil, false
	}
	return entry.IDs, true
}

func (c *osvCache) storeQuery(query osvQuery, ids []string) {
	c.Queries[osvCacheKey(query)] = cachedOSVQuery{FetchedAt: c.now.UTC(), IDs: ids}
	c.changed = true
}

func (c *osvCache) record(id string, limit time.Duration) (osvRecord, bool) {
	entry, ok := c.Records[id]
	if !ok || !c.within(entry.FetchedAt, limit) {
		return osvRecord{}, false
	}
	return entry.Record, true
}

func (c *osvCache) storeRecord(id string, record osvRecord) {
	c.Records[id] = cachedOSVRecord{FetchedAt: c.now.UTC(), Record: record}
	c.changed = true
}

func osvCacheKey(query osvQuery) string {
	return query.Package.Ecosystem + ":" + query.Package.Name + "@" + query.Version
}
