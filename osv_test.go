package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeOSV serves querybatch from ids keyed by "name@version" and records by ID.
type fakeOSV struct {
	ids     map[string][]string
	records map[string]string
	queries []string
}

func (f *fakeOSV) client(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.osv.dev" {
			return jsonResponse(req, http.StatusNotFound, `{}`), nil
		}
		if id, ok := strings.CutPrefix(req.URL.Path, "/v1/vulns/"); ok {
			record, ok := f.records[id]
			if !ok {
				return jsonResponse(req, http.StatusNotFound, `{}`), nil
			}
			return jsonResponse(req, http.StatusOK, record), nil
		}

		data, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		var batch osvBatchRequest
		if err := json.Unmarshal(data, &batch); err != nil {
			return nil, err
		}
		results := make([]map[string]any, 0, len(batch.Queries))
		for _, query := range batch.Queries {
			key := query.Package.Name + "@" + query.Version + query.PageToken
			f.queries = append(f.queries, query.Package.Ecosystem+":"+key)
			vulns := make([]map[string]string, 0)
			result := map[string]any{}
			for _, id := range f.ids[key] {
				if token, ok := strings.CutPrefix(id, "page:"); ok {
					result["next_page_token"] = token
					continue
				}
				vulns = append(vulns, map[string]string{"id": id})
			}
			result["vulns"] = vulns
			results = append(results, result)
		}
		body, err := json.Marshal(map[string]any{"results": results})
		if err != nil {
			return nil, err
		}
		return jsonResponse(req, http.StatusOK, string(body)), nil
	})}
}

func findingNames(findings []finding) []string {
	names := make([]string, 0, len(findings))
	for _, finding := range findings {
		names = append(names, finding.Dependency.Name+":"+finding.Feed.Type)
	}
	return names
}

func TestOSVQueryFor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		dep  dependencyRef
		want string
	}{
		{"npm pinned", dependencyRef{Ecosystem: ecosystemNPM, Name: "@Scope/Pkg", Version: "1.2.3"}, "npm:@Scope/Pkg@1.2.3"},
		{"npm range", dependencyRef{Ecosystem: ecosystemNPM, Name: "pkg", VersionSpec: "^1.0.0"}, "npm:pkg@"},
		{"npm partial version is a range", dependencyRef{Ecosystem: ecosystemNPM, Name: "pkg", Version: "1.2", VersionSpec: "1.2"}, "npm:pkg@"},
		{"npm URL stays local", dependencyRef{Ecosystem: ecosystemNPM, Name: "pkg", Version: "git+https://host/r", VersionSpec: "git+https://host/r"}, "npm:pkg@"},
		{"npm alias", dependencyRef{Ecosystem: ecosystemNPM, Name: "alias", VersionSpec: "npm:@evil/real@1.0.0"}, "npm:@evil/real@1.0.0"},
		{"npm alias range", dependencyRef{Ecosystem: ecosystemNPM, Name: "alias", VersionSpec: "npm:real@^1"}, "npm:real@"},
		{"npm alias without version", dependencyRef{Ecosystem: ecosystemNPM, Name: "alias", VersionSpec: "npm:@evil/real"}, "npm:@evil/real@"},
		{"npm workspace", dependencyRef{Ecosystem: ecosystemNPM, Name: "pkg", VersionSpec: "workspace:*"}, ""},
		{"npm v1 lock file version", dependencyRef{Ecosystem: ecosystemNPM, Name: "pkg", Version: "file:packages/pkg"}, ""},
		{"python", dependencyRef{Ecosystem: ecosystemPython, Name: "Bad_Py", Version: "2.0rc1"}, "PyPI:bad-py@2.0rc1"},
		{"python wildcard", dependencyRef{Ecosystem: ecosystemPython, Name: "pkg", Version: "1.*"}, "PyPI:pkg@"},
		{"go keeps case", dependencyRef{Ecosystem: ecosystemGo, Name: "github.com/Foo/bar", Version: "0.0.0-20200101000000-abcdefabcdef"}, "Go:github.com/Foo/bar@0.0.0-20200101000000-abcdefabcdef"},
		{"composer", dependencyRef{Ecosystem: ecosystemPHP, Name: "Vendor/Pkg", Version: "v1.2.3.4"}, "Packagist:vendor/pkg@1.2.3.4"},
		{"composer branch", dependencyRef{Ecosystem: ecosystemPHP, Name: "vendor/pkg", Version: "dev-main"}, "Packagist:vendor/pkg@"},
		{"composer platform", dependencyRef{Ecosystem: ecosystemPHP, Name: "lib-openssl"}, ""},
		{"cargo", dependencyRef{Ecosystem: ecosystemRust, Name: "serde", Version: "1.0.5"}, "crates.io:serde@1.0.5"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got := ""
			if query, ok := osvQueryFor(test.dep); ok {
				got = query.Package.Ecosystem + ":" + query.Package.Name + "@" + query.Version
			}
			if got != test.want {
				t.Fatalf("got %q want %q", got, test.want)
			}
		})
	}
}

func TestCheckOSVReportsOnlyApplicableMaliciousRecords(t *testing.T) {
	t.Parallel()

	fake := &fakeOSV{
		ids: map[string][]string{
			"pinned@1.0.0":     {"GHSA-1", "MAL-pinned"},
			"vulnerable@1.0.0": {"GHSA-2"},
			"all-bad@":         {"MAL-all"},
			"some-bad@":        {"MAL-some"},
			"fixed@":           {"MAL-fixed"},
			"withdrawn@1.0.0":  {"MAL-withdrawn"},
			"vendor/pkg@":      {"MAL-composer"},
			"vendor/other@":    {"MAL-other"},
			"paged@":           {"GHSA-3", "page:next"},
			"paged@next":       {"MAL-paged"},
		},
		records: map[string]string{
			"MAL-pinned":    `{"published":"2026-01-02T00:00:00Z"}`,
			"MAL-all":       `{"affected":[{"package":{"name":"all-bad","ecosystem":"npm"},"versions":["1.0.0"],"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
			"MAL-some":      `{"affected":[{"package":{"name":"some-bad","ecosystem":"npm"},"versions":["1.0.1"]},{"package":{"name":"different","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
			"MAL-fixed":     `{"affected":[{"package":{"name":"fixed","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.1.0"}]}]}]}`,
			"MAL-withdrawn": `{"withdrawn":"2026-01-02T00:00:00Z"}`,
			"MAL-composer":  `{"affected":[{"package":{"name":"vendor/pkg","ecosystem":"Packagist"},"versions":["5.0.2"]}]}`,
			"MAL-other":     `{"affected":[{"package":{"name":"vendor/other","ecosystem":"Packagist"},"versions":["5.0.2"]}]}`,
			"MAL-paged":     `{"affected":[{"package":{"name":"paged","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
		},
	}
	deps := []dependencyRef{
		{Ecosystem: ecosystemNPM, Name: "pinned", Version: "1.0.0", Source: "a"},
		{Ecosystem: ecosystemNPM, Name: "pinned", Version: "1.0.0", Source: "b"},
		{Ecosystem: ecosystemNPM, Name: "vulnerable", Version: "1.0.0"},
		{Ecosystem: ecosystemNPM, Name: "all-bad", VersionSpec: "^1.0.0"},
		{Ecosystem: ecosystemNPM, Name: "some-bad", VersionSpec: "^1.0.0"},
		{Ecosystem: ecosystemNPM, Name: "fixed", VersionSpec: "^1.0.0"},
		{Ecosystem: ecosystemNPM, Name: "withdrawn", Version: "1.0.0"},
		{Ecosystem: ecosystemPHP, Name: "vendor/pkg", VersionSpec: "^5.0"},
		{Ecosystem: ecosystemPHP, Name: "vendor/other", VersionSpec: "^4.0"},
		{Ecosystem: ecosystemNPM, Name: "paged", VersionSpec: "*"},
	}

	result, err := checkOSV(context.Background(), fake.client(t), deps, emptyOSVCache(t))
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	findings := result.findings
	if result.checked != 9 || result.cached != 0 {
		t.Fatalf("checked=%d cached=%d, want 9 and 0", result.checked, result.cached)
	}
	want := []string{"pinned:MAL-pinned", "pinned:MAL-pinned", "all-bad:MAL-all", "vendor/pkg:MAL-composer", "paged:MAL-paged"}
	if got := findingNames(findings); !slices.Equal(got, want) {
		t.Fatalf("unexpected findings: got %v want %v", got, want)
	}
	if got := findings[0].Advisory; got != "https://osv.dev/vulnerability/MAL-pinned" {
		t.Fatalf("unexpected advisory: %s", got)
	}
}

func TestCheckOSVKeepsPinnedMatchesWhenRecordIsUnavailable(t *testing.T) {
	t.Parallel()

	fake := &fakeOSV{ids: map[string][]string{"pkg@1.0.0": {"MAL-1"}, "pkg@": {"MAL-1"}}}
	pinned := dependencyRef{Ecosystem: ecosystemNPM, Name: "pkg", Version: "1.0.0"}
	unpinned := dependencyRef{Ecosystem: ecosystemNPM, Name: "pkg", VersionSpec: "*"}

	result, err := checkOSV(context.Background(), fake.client(t), []dependencyRef{pinned}, emptyOSVCache(t))
	if err != nil || len(result.findings) != 1 {
		t.Fatalf("pinned: findings=%v err=%v", result.findings, err)
	}
	result, err = checkOSV(context.Background(), fake.client(t), []dependencyRef{pinned, unpinned}, emptyOSVCache(t))
	if err == nil || len(result.findings) != 1 {
		t.Fatalf("unpinned lookup failure must be reported: findings=%v err=%v", result.findings, err)
	}
}

func TestCheckOSVSplitsBatches(t *testing.T) {
	t.Parallel()

	fake := &fakeOSV{}
	deps := make([]dependencyRef, 0, osvBatchLimit+1)
	for i := range osvBatchLimit + 1 {
		deps = append(deps, dependencyRef{Ecosystem: ecosystemNPM, Name: "pkg" + strings.Repeat("x", i), Version: "1.0.0"})
	}
	requests := 0
	inner := fake.client(t).Transport
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		return inner.RoundTrip(req)
	})}
	if _, err := checkOSV(context.Background(), client, deps, emptyOSVCache(t)); err != nil {
		t.Fatalf("check: %v", err)
	}
	if requests != 2 || len(fake.queries) != osvBatchLimit+1 {
		t.Fatalf("requests=%d queries=%d", requests, len(fake.queries))
	}
}

func TestRunWithOSV(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, client *http.Client, extra ...string) (int, string, string) {
		t.Helper()
		dir := t.TempDir()
		writeTestFiles(t, dir, map[string]string{"package.json": `{"dependencies":{"evil":"1.0.0"}}`})
		var stdout, stderr strings.Builder
		args := append([]string{"--dir", dir, "--cache-file", filepath.Join(t.TempDir(), "cache.json"), "--feed-url", "https://example.test/feed"}, extra...)
		code := runWithClient(context.Background(), &stdout, &stderr, args, client)
		return code, stdout.String(), stderr.String()
	}
	unavailable := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "api.osv.dev" {
			return jsonResponse(req, http.StatusForbidden, `{}`), nil
		}
		return jsonResponse(req, http.StatusNotFound, `{}`), nil
	})}

	t.Run("match", func(t *testing.T) {
		t.Parallel()
		fake := &fakeOSV{
			ids:     map[string][]string{"evil@1.0.0": {"MAL-1"}},
			records: map[string]string{"MAL-1": `{"published":"2026-01-02T00:00:00Z"}`},
		}
		code, stdout, stderr := run(t, fake.client(t))
		if code != 1 || !strings.Contains(stdout, "[npm, MAL-1, published 2026-01-02T00:00:00Z] https://osv.dev/vulnerability/MAL-1") {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
	})
	t.Run("outage is not a clean result", func(t *testing.T) {
		t.Parallel()
		code, stdout, stderr := run(t, unavailable)
		if code != 2 || strings.Contains(stdout, "No malicious") || !strings.Contains(stderr, "--no-osv") {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
	})
	t.Run("outage keeps feed matches", func(t *testing.T) {
		t.Parallel()
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/16/packages") {
				return jsonResponse(req, http.StatusOK, `[{"name":"evil","version":"1.0.0","type":"npm"}]`), nil
			}
			return unavailable.Transport.RoundTrip(req)
		})}
		code, stdout, stderr := run(t, client)
		if code != 1 || !strings.Contains(stdout, "- evil@1.0.0") || !strings.Contains(stderr, "incomplete") {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		code, stdout, stderr := run(t, unavailable, "--no-osv")
		if code != 0 || !strings.Contains(stdout, "OSV: skipped") {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
	})
}
