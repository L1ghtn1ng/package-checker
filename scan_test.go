package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func scanDirectory(dir string, entries []feedEntry) ([]finding, int, error) {
	deps, scannedFiles, err := collectDependencies(dir)
	if err != nil {
		return nil, 0, err
	}
	findings := matchFeed(deps, entries)
	sortFindings(findings)
	return findings, scannedFiles, nil
}

func TestScanDirectoryMatchesSocketPackagesByEcosystemNameAndVersion(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	files := map[string]string{
		"package.json":     `{"dependencies":{"@scope/bad":"1.2.3","plain-bad":"4.5.6","range-only":"^1.0.0"}}`,
		"pyproject.toml":   "[project]\ndependencies = [\"Bad_Py==2.0.0\"]\n",
		"go.mod":           "module example.test/app\n\nrequire github.com/bad/module v0.1.0\n",
		"composer.json":    `{"require":{"vendor/bad":"3.2.1"}}`,
		"requirements.txt": "safe==1.0.0\n",
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	entries := []feedEntry{
		{Namespace: "scope", Name: "bad", Version: "1.2.3", Type: "npm"},
		{Name: "plain-bad", Versions: []string{"4.5.6"}, Type: "npm"},
		{Name: "range-only", Version: "1.0.0", Type: "npm"},
		{Name: "bad-py", Version: "2.0.0", Type: "pypi"},
		{Name: "github.com/bad/module", Version: "0.1.0", Type: "golang"},
		{Name: "vendor/bad", Version: "3.2.1", Type: "composer"},
	}

	findings, scannedFiles, err := scanDirectory(dir, entries)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if scannedFiles != len(files) {
		t.Fatalf("unexpected scanned files: got %d want %d", scannedFiles, len(files))
	}

	got := make([]string, 0, len(findings))
	for _, finding := range findings {
		got = append(got, string(finding.Dependency.Ecosystem)+":"+finding.Dependency.Name+"@"+finding.Dependency.Version)
	}
	want := []string{
		"php:vendor/bad@3.2.1",
		"golang:github.com/bad/module@0.1.0",
		"npm:@scope/bad@1.2.3",
		"npm:plain-bad@4.5.6",
		"python:bad_py@2.0.0",
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected findings: got %v want %v", got, want)
	}
}

func TestScanDirectoryMatchesInstalledNodeModulesPackages(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{}}`), 0o600); err != nil {
		t.Fatalf("write root package.json: %v", err)
	}

	nodeModulesFiles := map[string]string{
		"node_modules/plain/package.json":                     `{"name":"plain","version":"1.2.3"}`,
		"node_modules/@scope/pkg/package.json":                `{"name":"@scope/pkg","version":"4.5.6"}`,
		"node_modules/no-name/package.json":                   `{"version":"7.8.9"}`,
		"node_modules/range-mismatch/package.json":            `{"name":"range-mismatch","version":"2.0.0"}`,
		"node_modules/plain/node_modules/nested/package.json": `{"name":"nested","version":"9.9.9"}`,
	}
	for name, data := range nodeModulesFiles {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("create %s parent: %v", name, err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	entries := []feedEntry{
		{Name: "plain", Version: "1.2.3", Type: "npm"},
		{Namespace: "scope", Name: "pkg", Version: "4.5.6", Type: "npm"},
		{Name: "no-name", Version: "7.8.9", Type: "npm"},
		{Name: "range-mismatch", Version: "1.0.0", Type: "npm"},
		{Name: "nested", Version: "9.9.9", Type: "npm"},
	}

	findings, scannedFiles, err := scanDirectory(dir, entries)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if scannedFiles != 5 {
		t.Fatalf("unexpected scanned files: got %d want 5", scannedFiles)
	}

	got := make([]string, 0, len(findings))
	for _, finding := range findings {
		got = append(got, finding.Dependency.Name+"@"+finding.Dependency.Version)
	}
	want := []string{"@scope/pkg@4.5.6", "no-name@7.8.9", "plain@1.2.3"}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected findings: got %v want %v", got, want)
	}
}

func TestScanDirectoryScansNodeModulesWithoutRootManifest(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	packageJSONPath := filepath.Join(dir, "node_modules", "plain", "package.json")
	if err := os.MkdirAll(filepath.Dir(packageJSONPath), 0o700); err != nil {
		t.Fatalf("create node_modules package dir: %v", err)
	}
	if err := os.WriteFile(packageJSONPath, []byte(`{"name":"plain","version":"1.2.3"}`), 0o600); err != nil {
		t.Fatalf("write package.json: %v", err)
	}

	findings, scannedFiles, err := scanDirectory(dir, []feedEntry{
		{Name: "plain", Version: "1.2.3", Type: "npm"},
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if scannedFiles != 1 {
		t.Fatalf("unexpected scanned files: got %d want 1", scannedFiles)
	}
	if len(findings) != 1 || findings[0].Dependency.Name != "plain" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestScanDirectoryMatchesComposerConstraintVersions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	data := `{
		"require": {
			"laravel-lang/lang": "^1.0.2",
			"illuminate/support": "^11.45.3|^12.41.1|^13.0",
			"vendor/mismatch": "^2.0.0"
		}
	}`
	if err := os.WriteFile(filepath.Join(dir, "composer.json"), []byte(data), 0o600); err != nil {
		t.Fatalf("write composer.json: %v", err)
	}

	findings, scannedFiles, err := scanDirectory(dir, []feedEntry{
		{Namespace: "laravel-lang", Name: "lang", Version: "1.0.2", Type: "composer"},
		{Name: "illuminate/support", Version: "12.41.1", Type: "composer"},
		{Name: "vendor/mismatch", Version: "1.0.0", Type: "composer"},
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if scannedFiles != 1 {
		t.Fatalf("unexpected scanned files: got %d want 1", scannedFiles)
	}

	got := make([]string, 0, len(findings))
	for _, finding := range findings {
		got = append(got, finding.Dependency.Name)
	}
	want := []string{"illuminate/support", "laravel-lang/lang"}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected findings: got %v want %v", got, want)
	}
}

func TestComposerConstraintAllowsVersionEdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		spec    string
		version string
		want    bool
	}{
		{
			name:    "stable exact does not allow prerelease",
			spec:    "1.0.0",
			version: "1.0.0-beta",
			want:    false,
		},
		{
			name:    "stable caret does not allow prerelease below lower bound",
			spec:    "^1.0.0",
			version: "1.0.0-beta",
			want:    false,
		},
		{
			name:    "explicit prerelease allows matching prerelease",
			spec:    "1.0.0-beta",
			version: "1.0.0-beta",
			want:    true,
		},
		{
			name:    "tilde major shorthand allows next minor before next major",
			spec:    "~1",
			version: "1.9.0",
			want:    true,
		},
		{
			name:    "tilde minor shorthand allows next minor before next major",
			spec:    "~1.2",
			version: "1.9.0",
			want:    true,
		},
		{
			name:    "tilde minor shorthand rejects next major",
			spec:    "~1.2",
			version: "2.0.0",
			want:    false,
		},
		{
			name:    "tilde patch shorthand rejects next minor",
			spec:    "~1.2.3",
			version: "1.3.0",
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := composerConstraintAllowsVersion(tt.spec, tt.version)
			if got != tt.want {
				t.Fatalf("composerConstraintAllowsVersion(%q, %q) = %t, want %t", tt.spec, tt.version, got, tt.want)
			}
		})
	}
}

func TestScanDirectoryMatchesLockfileDependencies(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	files := map[string]string{
		"package-lock.json": `{
			"lockfileVersion": 3,
			"packages": {
				"": {"name": "app", "version": "1.0.0"},
				"node_modules/plain": {"version": "1.2.3"},
				"node_modules/@scope/pkg": {"version": "4.5.6"}
			}
		}`,
		"composer.lock": `{
			"packages": [
				{"name": "laravel-lang/lang", "version": "1.0.2"},
				{"name": "vendor/mismatch", "version": "2.0.0"}
			]
		}`,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	findings, scannedFiles, err := scanDirectory(dir, []feedEntry{
		{Name: "plain", Version: "1.2.3", Type: "npm"},
		{Namespace: "scope", Name: "pkg", Version: "4.5.6", Type: "npm"},
		{Namespace: "laravel-lang", Name: "lang", Version: "1.0.2", Type: "composer"},
		{Name: "vendor/mismatch", Version: "1.0.0", Type: "composer"},
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if scannedFiles != 2 {
		t.Fatalf("unexpected scanned files: got %d want 2", scannedFiles)
	}

	got := make([]string, 0, len(findings))
	for _, finding := range findings {
		got = append(got, string(finding.Dependency.Ecosystem)+":"+finding.Dependency.Name+"@"+finding.Dependency.Version)
	}
	want := []string{
		"npm:@scope/pkg@4.5.6",
		"npm:plain@1.2.3",
		"php:laravel-lang/lang@1.0.2",
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected findings: got %v want %v", got, want)
	}
}

func TestScanDirectoryMatchesCargoDependencies(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	files := map[string]string{
		"Cargo.toml": `
[dependencies]
sui_move_build_helper = "0.1"
safe-crate = "2"
`,
		"Cargo.lock": `
version = 4

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "sui_move_build_helper"
version = "0.1.1"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "safe-crate"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	findings, scannedFiles, err := scanDirectory(dir, []feedEntry{
		{Name: "sui-move-build-helper", Version: "0.1.1", Type: "cargo"},
		{Name: "safe-crate", Version: "1.0.0", Type: "cargo"},
		{Name: "app", Version: "0.1.0", Type: "cargo"},
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if scannedFiles != 2 {
		t.Fatalf("unexpected scanned files: got %d want 2", scannedFiles)
	}

	got := make([]string, 0, len(findings))
	for _, finding := range findings {
		got = append(got, filepath.Base(finding.Dependency.Source)+":"+finding.Dependency.Name+"@"+finding.Dependency.Version)
	}
	want := []string{
		"Cargo.lock:sui_move_build_helper@0.1.1",
		"Cargo.toml:sui_move_build_helper@",
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected findings: got %v want %v", got, want)
	}
}

func TestCargoRequirementAllowsVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		spec    string
		version string
		want    bool
	}{
		{spec: "1.2.3", version: "1.9.0", want: true},
		{spec: "1.2.3", version: "2.0.0", want: false},
		{spec: "1.2.3", version: "1.2.2", want: false},
		{spec: "0.2.3", version: "0.2.9", want: true},
		{spec: "0.2.3", version: "0.3.0", want: false},
		{spec: "0.0.3", version: "0.0.4", want: false},
		{spec: "^0.0", version: "0.0.7", want: true},
		{spec: "^0.0", version: "0.1.0", want: false},
		{spec: "0", version: "0.9.0", want: true},
		{spec: "~1.2.3", version: "1.2.9", want: true},
		{spec: "~1.2.3", version: "1.3.0", want: false},
		{spec: "~1", version: "1.9.0", want: true},
		{spec: "=1.2.3", version: "1.2.3", want: true},
		{spec: "=1.2.3", version: "1.2.4", want: false},
		{spec: "=1.2", version: "1.2.8", want: true},
		{spec: ">=1.0, <1.5", version: "1.4.9", want: true},
		{spec: ">=1.0, <1.5", version: "1.5.0", want: false},
		{spec: ">1.2", version: "1.2.9", want: false},
		{spec: ">1.2", version: "1.3.0", want: true},
		{spec: "<=1.2", version: "1.2.9", want: true},
		{spec: "1.*", version: "1.8.0", want: true},
		{spec: "1.2.*", version: "1.3.0", want: false},
		{spec: "*", version: "4.0.0", want: true},
		{spec: "1", version: "1.1.0-beta", want: false},
		{spec: "1.1.0-beta", version: "1.1.0-beta", want: true},
		{spec: ">=1.0.0-alpha.2", version: "1.0.0-alpha.10", want: true},
		{spec: ">=1.0.0-alpha.10", version: "1.0.0-alpha.2", want: false},
		{spec: "<1.0.0-alpha.10", version: "1.0.0-alpha.2", want: true},
		{spec: "", version: "1.0.0", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.spec+"/"+tt.version, func(t *testing.T) {
			t.Parallel()

			got := cargoRequirementAllowsVersion(tt.spec, tt.version)
			if got != tt.want {
				t.Fatalf("cargoRequirementAllowsVersion(%q, %q) = %t, want %t", tt.spec, tt.version, got, tt.want)
			}
		})
	}
}

func TestScanDirectoryMatchesUnversionedCargoDependenciesWithoutLockfile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	manifest := `
[dependencies]
git-crate = { git = "https://example.com/git-crate.git" }
inherited = { workspace = true }
pinned-inherited = { workspace = true }

[workspace.dependencies]
pinned-inherited = "=2.0.0"
`
	if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(manifest), 0o600); err != nil {
		t.Fatalf("write Cargo.toml: %v", err)
	}

	findings, _, err := scanDirectory(dir, []feedEntry{
		{Name: "git-crate", Version: "0.3.1", Type: "cargo"},
		{Name: "inherited", Version: "1.4.0", Type: "cargo"},
		{Name: "pinned-inherited", Version: "2.0.1", Type: "cargo"},
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	got := make([]string, 0, len(findings))
	for _, finding := range findings {
		got = append(got, finding.Dependency.Name)
	}
	want := []string{"git-crate", "inherited"}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected findings: got %v want %v", got, want)
	}
}

func TestComparePrerelease(t *testing.T) {
	t.Parallel()

	ordered := []string{"alpha", "alpha.1", "alpha.beta", "beta", "beta.2", "beta.11", "rc.1"}
	for i := range len(ordered) - 1 {
		if got := comparePrerelease(ordered[i], ordered[i+1]); got != -1 {
			t.Fatalf("comparePrerelease(%q, %q) = %d, want -1", ordered[i], ordered[i+1], got)
		}
		if got := comparePrerelease(ordered[i+1], ordered[i]); got != 1 {
			t.Fatalf("comparePrerelease(%q, %q) = %d, want 1", ordered[i+1], ordered[i], got)
		}
	}
	if got := comparePrerelease("rc.1", "rc.1"); got != 0 {
		t.Fatalf("comparePrerelease(rc.1, rc.1) = %d, want 0", got)
	}
}

func TestCollectDependenciesSkipsWorkspaceLinksInNodeModules(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"packages/local/package.json":                                `{"name":"local","version":"1.0.0"}`,
		"node_modules/.pnpm/dep@2.0.0/node_modules/dep/package.json": `{"name":"dep","version":"2.0.0"}`,
	})
	for link, target := range map[string]string{
		"local": filepath.Join(dir, "packages", "local"),
		"dep":   filepath.Join(dir, "node_modules", ".pnpm", "dep@2.0.0", "node_modules", "dep"),
	} {
		if err := os.Symlink(target, filepath.Join(dir, "node_modules", link)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}

	deps, _, err := collectDependencies(dir)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if got, want := dependencyNameVersions(deps), []string{"dep@2.0.0"}; !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
}
