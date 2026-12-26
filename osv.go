package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const osvAPIURL = "https://api.osv.dev/v1"
const osvAdvisoryURL = "https://osv.dev/vulnerability/"

// osvMaliciousPrefix marks reports from the OpenSSF malicious-packages database.
// Every other OSV record describes an ordinary vulnerability.
const osvMaliciousPrefix = "MAL-"

// osvBatchLimit is the most queries osv.dev accepts in one querybatch request.
const osvBatchLimit = 1000

// osv.dev treats a version it cannot parse as affected by almost everything, so
// only well-formed versions are sent. This also keeps specs such as
// git+https://user:token@host/repo from leaving the machine.
var (
	osvSemverPattern   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$`)
	osvPythonPattern   = regexp.MustCompile(`^[0-9][0-9A-Za-z.!+_-]*$`)
	osvComposerPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*([-+][0-9A-Za-z.+-]+)?$`)
)

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

// osvQuery asks about one package. Without a version it returns every record for
// the package, whichever versions are affected.
type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version,omitempty"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

type osvRecord struct {
	ID        string        `json:"id"`
	Published string        `json:"published"`
	Withdrawn string        `json:"withdrawn"`
	Affected  []osvAffected `json:"affected"`
}

type osvAffected struct {
	Package  osvPackage `json:"package"`
	Versions []string   `json:"versions"`
	Ranges   []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced"`
			Fixed        string `json:"fixed"`
			LastAffected string `json:"last_affected"`
			Limit        string `json:"limit"`
		} `json:"events"`
	} `json:"ranges"`
}

type osvResult struct {
	findings []finding
	checked  int // distinct packages looked up
	cached   int // of those, answered by a current cache entry
	// staleErr is why expired cache entries were used in place of osv.dev.
	staleErr error
}

// checkOSV reports the dependencies that osv.dev lists as malicious, asking only
// about packages without a current cache entry. Findings made before an error are
// returned with it, so a partial outage never hides a known malicious package.
func checkOSV(ctx context.Context, client *http.Client, deps []dependencyRef, cache *osvCache) (osvResult, error) {
	var result osvResult
	matches := map[osvQuery][]string{}
	queries := make([]osvQuery, 0, len(deps))
	queued := map[osvQuery]struct{}{}
	for _, dep := range deps {
		query, ok := osvQueryFor(dep)
		if !ok {
			continue
		}
		if _, exists := queued[query]; exists {
			continue
		}
		queued[query] = struct{}{}
		result.checked++
		if ids, ok := cache.query(query, osvCacheTTL); ok {
			matches[query] = ids
			result.cached++
			continue
		}
		queries = append(queries, query)
	}

	fetched, complete, queryErr := queryOSV(ctx, client, queries)
	unanswered := false
	for _, query := range queries {
		matches[query] = fetched[query]
		if _, ok := complete[query]; ok {
			cache.storeQuery(query, fetched[query])
			continue
		}
		if ids, ok := cache.query(query, osvCacheMaxAge); ok {
			matches[query] = append(matches[query], ids...)
			result.staleErr = queryErr
			continue
		}
		unanswered = true
	}

	var errs []error
	if unanswered {
		errs = append(errs, queryErr)
	}
	type lookup struct {
		record osvRecord
		err    error
	}
	records := map[string]lookup{}
	unresolved := map[string]struct{}{}
	seen := map[string]struct{}{}
	for _, dep := range deps {
		query, ok := osvQueryFor(dep)
		if !ok {
			continue
		}
		for _, id := range matches[query] {
			details, ok := records[id]
			if !ok {
				details.record, ok = cache.record(id, osvCacheTTL)
			}
			if !ok {
				details.record, details.err = fetchOSVRecord(ctx, client, id)
				if details.err == nil {
					cache.storeRecord(id, details.record)
				} else if record, ok := cache.record(id, osvCacheMaxAge); ok {
					result.staleErr = details.err
					details = lookup{record: record}
				}
			}
			records[id] = details
			// A versioned match stands without the record's details; any other
			// dependency stays undecided.
			if details.err != nil && query.Version == "" {
				if _, reported := unresolved[id]; !reported {
					unresolved[id] = struct{}{}
					errs = append(errs, details.err)
				}
			}
			entry, ok := osvFeedEntry(dep, query, id, details.record, details.err)
			if !ok {
				continue
			}
			key := findingKey(dep)
			if _, exists := seen[key]; !exists {
				seen[key] = struct{}{}
				result.findings = append(result.findings, finding{Dependency: dep, Feed: entry, Advisory: osvAdvisoryURL + url.PathEscape(id)})
			}
			break
		}
	}

	return result, errors.Join(errs...)
}

// osvQueryFor builds the query for a dependency. It reports false for local code
// and for names that cannot come from a public registry.
func osvQueryFor(dep dependencyRef) (osvQuery, bool) {
	name := strings.TrimSpace(dep.Name)
	version := normalizeVersion(dep.Version)
	pattern := osvSemverPattern
	osvEcosystem := ""

	switch dep.Ecosystem {
	case ecosystemNPM:
		osvEcosystem = "npm"
		spec := dep.VersionSpec
		if spec == "" {
			spec = dep.Version
		}
		if isLocalNPMSpec(spec) {
			return osvQuery{}, false
		}
		// "alias": "npm:real-name@1.2.3" installs real-name.
		if target, ok := strings.CutPrefix(spec, "npm:"); ok {
			name, version = target, ""
			if at := strings.LastIndex(target, "@"); at > 0 {
				name, version = target[:at], extractExactVersion(target[at+1:])
			}
		}
	case ecosystemPython:
		osvEcosystem = "PyPI"
		name = normalizeDependencyName(ecosystemPython, name)
		pattern = osvPythonPattern
	case ecosystemGo:
		osvEcosystem = "Go"
	case ecosystemPHP:
		osvEcosystem = "Packagist"
		name = strings.ToLower(name)
		pattern = osvComposerPattern
		// Names without a vendor are platform requirements such as lib-openssl.
		if !strings.Contains(name, "/") {
			return osvQuery{}, false
		}
	case ecosystemRust:
		osvEcosystem = "crates.io"
	default:
		return osvQuery{}, false
	}
	if name == "" {
		return osvQuery{}, false
	}
	if !pattern.MatchString(version) {
		version = ""
	}
	return osvQuery{Package: osvPackage{Name: name, Ecosystem: osvEcosystem}, Version: version}, true
}

func isLocalNPMSpec(spec string) bool {
	for _, prefix := range []string{"file:", "link:", "portal:", "workspace:"} {
		if strings.HasPrefix(spec, prefix) {
			return true
		}
	}
	return false
}

// osvFeedEntry decides whether a record applies to a dependency. osv.dev has
// already compared exact versions; for anything else the record is matched under
// the same rules as the Socket feed.
func osvFeedEntry(dep dependencyRef, query osvQuery, id string, record osvRecord, recordErr error) (feedEntry, bool) {
	entry := feedEntry{Name: query.Package.Name, Ecosystem: dep.Ecosystem, Type: id, DatePublished: "unknown"}
	if recordErr != nil {
		return entry, query.Version != ""
	}
	if record.Withdrawn != "" {
		return feedEntry{}, false
	}
	if record.Published != "" {
		entry.DatePublished = record.Published
	}
	if query.Version != "" {
		return entry, true
	}

	wantName := normalizeDependencyName(dep.Ecosystem, query.Package.Name)
	for _, affected := range record.Affected {
		if affected.Package.Ecosystem != query.Package.Ecosystem || normalizeDependencyName(dep.Ecosystem, affected.Package.Name) != wantName {
			continue
		}
		versions, all := affected.maliciousVersions()
		if !all && len(versions) == 0 {
			continue
		}
		entry.Versions = versions
		if feedVersionMatches(dep, entry) {
			return entry, true
		}
	}
	return feedEntry{}, false
}

// maliciousVersions lists the versions known to be malicious, or reports true
// when every version of the package is.
func (a osvAffected) maliciousVersions() ([]string, bool) {
	versions := append([]string(nil), a.Versions...)
	for _, versionRange := range a.Ranges {
		if versionRange.Type == "GIT" {
			continue
		}
		fromStart, bounded := false, false
		for _, event := range versionRange.Events {
			switch {
			case event.Introduced == "0":
				fromStart = true
			case event.Introduced != "":
				versions = append(versions, event.Introduced)
			case event.LastAffected != "":
				versions = append(versions, event.LastAffected)
				bounded = true
			case event.Fixed != "" || event.Limit != "":
				bounded = true
			}
		}
		if fromStart && !bounded {
			return nil, true
		}
	}
	return versions, false
}

// queryOSV returns the IDs of the malicious package reports for each query, and
// the set of queries whose every result page was read.
func queryOSV(ctx context.Context, client *http.Client, queries []osvQuery) (map[osvQuery][]string, map[osvQuery]struct{}, error) {
	matches := map[osvQuery][]string{}
	complete := map[osvQuery]struct{}{}
	pending := queries
	for len(pending) > 0 {
		batch := pending[:min(len(pending), osvBatchLimit)]
		pending = pending[len(batch):]

		body, err := json.Marshal(osvBatchRequest{Queries: batch})
		if err != nil {
			return matches, complete, fmt.Errorf("encode query: %w", err)
		}
		var response osvBatchResponse
		if err := requestOSV(ctx, client, http.MethodPost, osvAPIURL+"/querybatch", body, &response); err != nil {
			return matches, complete, fmt.Errorf("query packages: %w", err)
		}
		if len(response.Results) != len(batch) {
			return matches, complete, fmt.Errorf("query packages: got %d results for %d queries", len(response.Results), len(batch))
		}

		nextPages := make([]osvQuery, 0)
		for i, result := range response.Results {
			query := batch[i]
			query.PageToken = ""
			for _, vuln := range result.Vulns {
				if strings.HasPrefix(vuln.ID, osvMaliciousPrefix) {
					matches[query] = append(matches[query], vuln.ID)
				}
			}
			if result.NextPageToken != "" {
				query.PageToken = result.NextPageToken
				nextPages = append(nextPages, query)
			} else {
				complete[query] = struct{}{}
			}
		}
		pending = append(nextPages, pending...)
	}
	return matches, complete, nil
}

func fetchOSVRecord(ctx context.Context, client *http.Client, id string) (osvRecord, error) {
	var record osvRecord
	if err := requestOSV(ctx, client, http.MethodGet, osvAPIURL+"/vulns/"+url.PathEscape(id), nil, &record); err != nil {
		return osvRecord{}, fmt.Errorf("fetch %s: %w", id, err)
	}
	return record, nil
}

func requestOSV(ctx context.Context, client *http.Client, method, requestURL string, body []byte, target any) error {
	for attempt := 1; ; attempt++ {
		retry, err := requestOSVOnce(ctx, client, method, requestURL, body, target)
		if err == nil || !retry {
			return err
		}
		if attempt == feedMaxAttempts {
			return fmt.Errorf("request failed after %d attempts: %w", feedMaxAttempts, err)
		}
		if err := waitForFeedRetry(ctx, feedRetryInitialDelay<<(attempt-1)); err != nil {
			return fmt.Errorf("wait to retry request: %w", err)
		}
	}
}

func requestOSVOnce(ctx context.Context, client *http.Client, method, requestURL string, body []byte, target any) (bool, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, requestURL, reader)
	if err != nil {
		return false, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", feedUserAgent())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := client.Do(req)
	if err != nil {
		return ctx.Err() == nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		retry := resp.StatusCode == http.StatusTooManyRequests || isRetryableFeedStatus(resp.StatusCode)
		return retry, fmt.Errorf("unexpected status %s", resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(target); err != nil {
		return false, fmt.Errorf("decode response: %w", err)
	}
	return false, nil
}
