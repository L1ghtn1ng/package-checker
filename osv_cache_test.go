package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

var osvTestTime = time.Date(2026, 3, 29, 12, 0, 0, 0, time.UTC)

func emptyOSVCache(t *testing.T) *osvCache {
	t.Helper()
	return loadOSVCache(filepath.Join(t.TempDir(), "missing.json"), osvTestTime)
}

func TestOSVCachePath(t *testing.T) {
	t.Parallel()

	for input, want := range map[string]string{
		filepath.Join("a.b", "feed.json"): filepath.Join("a.b", "feed-osv.json"),
		filepath.Join("a.b", "feed"):      filepath.Join("a.b", "feed-osv"),
	} {
		if got := osvCachePath(input); got != want {
			t.Errorf("osvCachePath(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestCheckOSVCache(t *testing.T) {
	t.Parallel()

	const allBad = `{"affected":[{"package":{"name":"bad","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`
	bad := dependencyRef{Ecosystem: ecosystemNPM, Name: "bad", VersionSpec: "^1.0.0"}
	safe := dependencyRef{Ecosystem: ecosystemNPM, Name: "safe", Version: "1.0.0"}
	added := dependencyRef{Ecosystem: ecosystemNPM, Name: "added", Version: "1.0.0"}

	// seed scans once and returns the cache file it wrote.
	seed := func(t *testing.T) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "cache", "osv.json")
		fake := &fakeOSV{ids: map[string][]string{"bad@": {"MAL-1"}}, records: map[string]string{"MAL-1": allBad}}
		cache := loadOSVCache(path, osvTestTime)
		if _, err := checkOSV(context.Background(), fake.client(t), []dependencyRef{bad, safe}, cache); err != nil {
			t.Fatalf("seed: %v", err)
		}
		if err := cache.save(path); err != nil {
			t.Fatalf("save: %v", err)
		}
		return path
	}
	offline := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonResponse(req, http.StatusForbidden, `{}`), nil
	})}

	t.Run("current answers need no requests", func(t *testing.T) {
		t.Parallel()
		cache := loadOSVCache(seed(t), osvTestTime.Add(osvCacheTTL-time.Second))
		result, err := checkOSV(context.Background(), offline, []dependencyRef{bad, safe}, cache)
		if err != nil || result.staleErr != nil || result.cached != 2 || len(result.findings) != 1 {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	})
	t.Run("only new packages are queried", func(t *testing.T) {
		t.Parallel()
		fake := &fakeOSV{}
		cache := loadOSVCache(seed(t), osvTestTime.Add(time.Hour))
		if _, err := checkOSV(context.Background(), fake.client(t), []dependencyRef{bad, safe, added}, cache); err != nil {
			t.Fatalf("check: %v", err)
		}
		if want := []string{"npm:added@1.0.0"}; !slices.Equal(fake.queries, want) {
			t.Fatalf("queries=%v want %v", fake.queries, want)
		}
	})
	t.Run("expired answers are refreshed", func(t *testing.T) {
		t.Parallel()
		fake := &fakeOSV{ids: map[string][]string{"safe@1.0.0": {"MAL-2"}}, records: map[string]string{"MAL-2": `{}`}}
		cache := loadOSVCache(seed(t), osvTestTime.Add(osvCacheTTL))
		result, err := checkOSV(context.Background(), fake.client(t), []dependencyRef{bad, safe}, cache)
		if err != nil || !slices.Equal(findingNames(result.findings), []string{"safe:MAL-2"}) {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	})
	t.Run("outage uses expired answers", func(t *testing.T) {
		t.Parallel()
		cache := loadOSVCache(seed(t), osvTestTime.Add(48*time.Hour))
		result, err := checkOSV(context.Background(), offline, []dependencyRef{bad, safe}, cache)
		if err != nil || result.staleErr == nil || len(result.findings) != 1 {
			t.Fatalf("result=%+v err=%v", result, err)
		}
		if cache.changed {
			t.Fatal("stale answers must not be stored as fresh")
		}
	})
	t.Run("outage with an uncached package fails", func(t *testing.T) {
		t.Parallel()
		cache := loadOSVCache(seed(t), osvTestTime.Add(48*time.Hour))
		result, err := checkOSV(context.Background(), offline, []dependencyRef{bad, added}, cache)
		if err == nil || len(result.findings) != 1 {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	})
	t.Run("answers past the maximum age are not used", func(t *testing.T) {
		t.Parallel()
		cache := loadOSVCache(seed(t), osvTestTime.Add(osvCacheMaxAge))
		if _, err := checkOSV(context.Background(), offline, []dependencyRef{safe}, cache); err == nil {
			t.Fatal("expected an error")
		}
	})
	t.Run("future timestamps are not trusted", func(t *testing.T) {
		t.Parallel()
		cache := loadOSVCache(seed(t), osvTestTime.Add(-time.Hour))
		if _, err := checkOSV(context.Background(), offline, []dependencyRef{safe}, cache); err == nil {
			t.Fatal("expected an error")
		}
	})
	t.Run("save prunes old answers", func(t *testing.T) {
		t.Parallel()
		path := seed(t)
		now := osvTestTime.Add(osvCacheMaxAge)
		cache := loadOSVCache(path, now)
		if _, err := checkOSV(context.Background(), (&fakeOSV{}).client(t), []dependencyRef{added}, cache); err != nil {
			t.Fatalf("check: %v", err)
		}
		if err := cache.save(path); err != nil {
			t.Fatalf("save: %v", err)
		}
		if reloaded := loadOSVCache(path, now); len(reloaded.Queries) != 1 || len(reloaded.Records) != 0 {
			t.Fatalf("unexpected cache: %+v", reloaded)
		}
	})
	t.Run("corrupt file is ignored", func(t *testing.T) {
		t.Parallel()
		path := seed(t)
		if err := os.WriteFile(path, []byte(`{"queries":{"npm:safe@1.0.0":`), 0o600); err != nil {
			t.Fatalf("corrupt cache: %v", err)
		}
		if cache := loadOSVCache(path, osvTestTime); len(cache.Queries) != 0 {
			t.Fatalf("unexpected cache: %+v", cache)
		}
	})
}

func TestCheckOSVDoesNotCachePartiallyReadResults(t *testing.T) {
	t.Parallel()

	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		if requests == 1 {
			return jsonResponse(req, http.StatusOK, `{"results":[{"vulns":[{"id":"GHSA-1"}],"next_page_token":"next"}]}`), nil
		}
		return jsonResponse(req, http.StatusForbidden, `{}`), nil
	})}
	cache := emptyOSVCache(t)
	_, err := checkOSV(context.Background(), client, []dependencyRef{{Ecosystem: ecosystemNPM, Name: "pkg", Version: "1.0.0"}}, cache)
	if err == nil || len(cache.Queries) != 0 {
		t.Fatalf("err=%v queries=%v", err, cache.Queries)
	}
}
