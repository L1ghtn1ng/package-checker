package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestParsePackageJSON(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "package.json")
	data := `{
		"dependencies": {"alpha":"1.0.0"},
		"devDependencies": {"beta":"1.0.0"},
		"optionalDependencies": {"gamma":"1.0.0"},
		"peerDependencies": {"@scope/delta":"1.0.0"}
	}`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write package.json: %v", err)
	}

	deps, err := parsePackageJSON(path)
	if err != nil {
		t.Fatalf("parse package.json: %v", err)
	}

	got := dependencyNames(deps)
	want := []string{"@scope/delta", "alpha", "beta", "gamma"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
	if deps[0].Version != "1.0.0" {
		t.Fatalf("expected exact package.json version, got %q", deps[0].Version)
	}
}

func TestParsePackageLock(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "package-lock.json")
	data := `{
		"name": "app",
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "app", "version": "1.0.0"},
			"node_modules/plain": {"version": "1.2.3"},
			"node_modules/@scope/pkg": {"version": "4.5.6"},
			"node_modules/named": {"name": "override-name", "version": "7.8.9"},
			"node_modules/plain/node_modules/nested": {"version": "9.9.9"},
			"node_modules/plain/node_modules/@scope/deep": {"version": "8.8.8"},
			"packages/local": {"name": "local", "version": "1.0.0"},
			"node_modules/local": {"resolved": "packages/local", "link": true}
		}
	}`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write package-lock.json: %v", err)
	}

	deps, err := parsePackageLock(path)
	if err != nil {
		t.Fatalf("parse package-lock.json: %v", err)
	}

	got := dependencyNameVersions(deps)
	want := []string{"@scope/deep@8.8.8", "@scope/pkg@4.5.6", "nested@9.9.9", "override-name@7.8.9", "plain@1.2.3"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
}

func TestParsePackageLockV1Dependencies(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "package-lock.json")
	data := `{
		"lockfileVersion": 1,
		"dependencies": {
			"plain": {
				"version": "1.2.3",
				"dependencies": {
					"nested": {"version": "9.9.9"}
				}
			},
			"@scope/pkg": {"version": "4.5.6"}
		}
	}`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write package-lock.json: %v", err)
	}

	deps, err := parsePackageLock(path)
	if err != nil {
		t.Fatalf("parse package-lock.json: %v", err)
	}

	got := dependencyNameVersions(deps)
	want := []string{"@scope/pkg@4.5.6", "nested@9.9.9", "plain@1.2.3"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
}

func TestParsePyproject(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "pyproject.toml")
	data := `
[project]
dependencies = ["Requests[socks]>=2.0", "example @ https://example.com/example.whl"]

[project.optional-dependencies]
dev = ["Flask>=3.0"]

[tool.poetry.dependencies]
python = "^3.12"
numpy = "^2.0"

[tool.poetry.dev-dependencies]
black = "^24.0"

[tool.poetry.group.test.dependencies]
pytest = "^8.0"
`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write pyproject.toml: %v", err)
	}

	deps, err := parsePyproject(path)
	if err != nil {
		t.Fatalf("parse pyproject.toml: %v", err)
	}

	got := dependencyNames(deps)
	want := []string{"black", "example", "flask", "numpy", "pytest", "requests"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
}

func TestParseRequirements(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "requirements.txt")
	data := `
# comment
requests[socks]>=2.31
Flask==3.0
--index-url https://example.com/simple
-r other.txt
-e git+https://github.com/example/project.git#egg=Editable_Pkg
pkgname @ https://example.com/pkg.whl
https://example.com/direct.whl
./vendor/local.whl
vendor/other.whl
commented==1.2.3  # via pip-compile
continued==2.3.4 \
hashed==3.4.5 --hash=sha256:abc
`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write requirements.txt: %v", err)
	}

	deps, err := parseRequirements(path)
	if err != nil {
		t.Fatalf("parse requirements.txt: %v", err)
	}

	got := dependencyNames(deps)
	want := []string{"commented", "continued", "editable_pkg", "flask", "hashed", "pkgname", "requests"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}

	versions := dependencyVersions(deps)
	for name, wantVersion := range map[string]string{
		"commented": "1.2.3",
		"continued": "2.3.4",
		"hashed":    "3.4.5",
	} {
		if versions[name] != wantVersion {
			t.Fatalf("unexpected %s version: got %q want %q", name, versions[name], wantVersion)
		}
	}
}

func TestParseGoMod(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "go.mod")
	data := `
module example.test/app

go 1.26

require github.com/example/direct v1.2.3

require (
	golang.org/x/mod v0.25.0
	github.com/example/indirect v0.1.0 // indirect
)
`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}

	deps, err := parseGoMod(path)
	if err != nil {
		t.Fatalf("parse go.mod: %v", err)
	}

	got := dependencyNames(deps)
	want := []string{"github.com/example/direct", "github.com/example/indirect", "golang.org/x/mod"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
	if deps[0].Version != "1.2.3" {
		t.Fatalf("unexpected Go version: %q", deps[0].Version)
	}
}

func TestParseComposerJSON(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "composer.json")
	data := `{
		"require": {
			"php": "^8.3",
			"ext-json": "*",
			"vendor/package": "1.2.3"
		},
		"require-dev": {
			"phpunit/phpunit": "^11.0"
		}
	}`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write composer.json: %v", err)
	}

	deps, err := parseComposerJSON(path)
	if err != nil {
		t.Fatalf("parse composer.json: %v", err)
	}

	got := dependencyNames(deps)
	want := []string{"phpunit/phpunit", "vendor/package"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
	if deps[1].Version != "1.2.3" {
		t.Fatalf("unexpected Composer exact version: %q", deps[1].Version)
	}
}

func TestParseComposerJSONWithProjectMetadataAndConstraints(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "composer.json")
	data := `{
		"name": "laravel/boost",
		"description": "Laravel Boost",
		"require": {
			"php": "^8.2",
			"laravel-lang/lang": "^1.0.2",
			"illuminate/support": "^11.45.3|^12.41.1|^13.0"
		},
		"require-dev": {
			"pestphp/pest": "^2.36.0|^3.8.4|^4.1.5"
		},
		"autoload": {
			"psr-4": {"Laravel\\Boost\\": "src/"}
		}
	}`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write composer.json: %v", err)
	}

	deps, err := parseComposerJSON(path)
	if err != nil {
		t.Fatalf("parse composer.json: %v", err)
	}

	got := dependencyNames(deps)
	want := []string{"illuminate/support", "laravel-lang/lang", "pestphp/pest"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
	versions := dependencyVersionSpecs(deps)
	if versions["laravel-lang/lang"] != "^1.0.2" {
		t.Fatalf("unexpected version spec: %q", versions["laravel-lang/lang"])
	}
}

func TestParseComposerLock(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "composer.lock")
	data := `{
		"packages": [
			{"name": "laravel-lang/lang", "version": "1.0.2"},
			{"name": "vendor/package", "version": "v2.3.4"}
		],
		"packages-dev": [
			{"name": "pestphp/pest", "version": "3.8.4"}
		]
	}`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write composer.lock: %v", err)
	}

	deps, err := parseComposerLock(path)
	if err != nil {
		t.Fatalf("parse composer.lock: %v", err)
	}

	got := dependencyNameVersions(deps)
	want := []string{"laravel-lang/lang@1.0.2", "pestphp/pest@3.8.4", "vendor/package@2.3.4"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
}

func TestParseCargoToml(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "Cargo.toml")
	data := `
[package]
name = "app"
version = "0.1.0"

[dependencies]
serde = "1.0"
pinned = "=0.4.2"
renamed = { package = "real-crate", version = "^2.1" }
from-git = { git = "https://example.com/from-git.git" }
local = { path = "../local" }
tokio = { workspace = true, features = ["rt"] }
inherited-elsewhere = { workspace = true }

[dev-dependencies]
serde = "1.0"
tempfile = { version = "3" }

[build-dependencies]
cc = "1.1"

[target.'cfg(unix)'.dependencies]
libc = "0.2"

[workspace.dependencies]
tokio = { version = "1", features = ["full"] }
`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write Cargo.toml: %v", err)
	}

	deps, err := parseCargoToml(path)
	if err != nil {
		t.Fatalf("parse Cargo.toml: %v", err)
	}

	got := dependencyNames(deps)
	want := []string{"cc", "from-git", "inherited-elsewhere", "libc", "pinned", "real-crate", "serde", "tempfile", "tokio"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}

	versions := dependencyVersions(deps)
	if versions["pinned"] != "0.4.2" {
		t.Fatalf("expected exact pinned version, got %q", versions["pinned"])
	}
	if versions["serde"] != "" {
		t.Fatalf("expected caret requirement to have no exact version, got %q", versions["serde"])
	}
	wantSpecs := map[string]string{
		"real-crate":          "^2.1",
		"from-git":            "*",
		"tokio":               "1",
		"inherited-elsewhere": "*",
	}
	for _, dep := range deps {
		if want, ok := wantSpecs[dep.Name]; ok && dep.VersionSpec != want {
			t.Fatalf("unexpected version spec for %s: got %q want %q", dep.Name, dep.VersionSpec, want)
		}
		if dep.Ecosystem != ecosystemRust {
			t.Fatalf("unexpected ecosystem for %s: %q", dep.Name, dep.Ecosystem)
		}
	}
}

func TestParseCargoTomlReportsOnlyInheritedWorkspaceDependencies(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	files := map[string]string{
		"Cargo.toml": `
[workspace]
members = ["crates/*"]
exclude = ["crates/ignored"]

[workspace.dependencies]
used-by-member = "1.2"
used-by-target = "0.4"
only-excluded = "3"
unused = "2"
`,
		"crates/app/Cargo.toml": `
[package]
name = "app"

[dependencies]
used-by-member = { workspace = true }

[target.'cfg(windows)'.dependencies]
used-by-target = { workspace = true }
`,
		"crates/ignored/Cargo.toml": `
[dependencies]
only-excluded = { workspace = true }
`,
	}
	writeTestFiles(t, dir, files)

	deps, err := parseCargoToml(filepath.Join(dir, "Cargo.toml"))
	if err != nil {
		t.Fatalf("parse Cargo.toml: %v", err)
	}

	got := dependencyNames(deps)
	want := []string{"used-by-member", "used-by-target"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
	if deps[0].VersionSpec != "1.2" {
		t.Fatalf("expected workspace version spec, got %q", deps[0].VersionSpec)
	}
}

func TestParseCargoTomlFollowsImplicitPathMembers(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	files := map[string]string{
		"Cargo.toml": `
[package]
name = "root"

[dependencies]
helper = { path = "helper" }
vendored = { path = "vendored" }

[workspace]
exclude = ["vendored"]

[workspace.dependencies]
from-path-member = "1"
from-nested-member = "2"
from-excluded = "3"
unused = "4"
`,
		"helper/Cargo.toml": `
[dependencies]
from-path-member = { workspace = true }
nested = { path = "../nested" }
`,
		"nested/Cargo.toml": `
[dev-dependencies]
from-nested-member = { workspace = true }
`,
		"vendored/Cargo.toml": `
[dependencies]
from-excluded = { workspace = true }
`,
	}
	writeTestFiles(t, dir, files)

	deps, err := parseCargoToml(filepath.Join(dir, "Cargo.toml"))
	if err != nil {
		t.Fatalf("parse Cargo.toml: %v", err)
	}

	got := dependencyNames(deps)
	want := []string{"from-nested-member", "from-path-member"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
}

func TestParseCargoTomlKeepsExplicitMembersThatAreAlsoExcluded(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"Cargo.toml": `
[workspace]
members = ["crates/app"]
exclude = ["crates"]

[workspace.dependencies]
flagged = "1"
`,
		"crates/app/Cargo.toml": `
[dependencies]
flagged = { workspace = true }
`,
	})

	deps, err := parseCargoToml(filepath.Join(dir, "Cargo.toml"))
	if err != nil {
		t.Fatalf("parse Cargo.toml: %v", err)
	}
	if got := dependencyNames(deps); !slices.Equal(got, []string{"flagged"}) {
		t.Fatalf("unexpected deps: got %v want [flagged]", got)
	}
}

func TestParseCargoTomlIgnoresCratesFromOtherWorkspaces(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	outside := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"Cargo.toml": `
[package]
name = "root"

[dependencies]
claimed = { path = "claimed" }
nested-root = { path = "nested-root" }
linked = { path = "linked" }
member = { path = "member" }

[workspace]

[workspace.dependencies]
from-claimed = "1"
from-nested-root = "1"
from-linked = "1"
from-member = "1"
`,
		"claimed/Cargo.toml": `
[package]
name = "claimed"
workspace = "../other"

[dependencies]
from-claimed = { workspace = true }
`,
		"other/Cargo.toml": `
[workspace]
members = ["../claimed"]
`,
		"nested-root/Cargo.toml": `
[package]
name = "nested-root"

[workspace]

[dependencies]
from-nested-root = { workspace = true }
`,
		"member/Cargo.toml": `
[package]
name = "member"
workspace = ".."

[dependencies]
from-member = { workspace = true }
`,
	})
	writeTestFiles(t, outside, map[string]string{
		"Cargo.toml": `
[dependencies]
from-linked = { workspace = true }
`,
	})
	if err := os.Symlink(outside, filepath.Join(dir, "linked")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	deps, err := parseCargoToml(filepath.Join(dir, "Cargo.toml"))
	if err != nil {
		t.Fatalf("parse Cargo.toml: %v", err)
	}
	if got := dependencyNames(deps); !slices.Equal(got, []string{"from-member"}) {
		t.Fatalf("unexpected deps: got %v want [from-member]", got)
	}
}

func TestParseCargoTomlTreatsRootDirectoryNameLiterally(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "project[1")
	writeTestFiles(t, dir, map[string]string{
		"Cargo.toml": `
[workspace]
members = ["crates/*"]

[workspace.dependencies]
flagged = "1"
`,
		"crates/app/Cargo.toml": `
[dependencies]
flagged = { workspace = true }
`,
	})

	deps, err := parseCargoToml(filepath.Join(dir, "Cargo.toml"))
	if err != nil {
		t.Fatalf("parse Cargo.toml: %v", err)
	}
	if got := dependencyNames(deps); !slices.Equal(got, []string{"flagged"}) {
		t.Fatalf("unexpected deps: got %v want [flagged]", got)
	}
}

func TestParseCargoTomlExpandsBackslashMemberPatternsOnWindows(t *testing.T) {
	t.Parallel()

	if runtime.GOOS != "windows" {
		t.Skip("backslash is a glob escape, not a path separator, outside Windows")
	}

	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"Cargo.toml": `
[workspace]
members = ['crates\*']

[workspace.dependencies]
flagged = "1"
`,
		"crates/app/Cargo.toml": `
[dependencies]
flagged = { workspace = true }
`,
	})

	deps, err := parseCargoToml(filepath.Join(dir, "Cargo.toml"))
	if err != nil {
		t.Fatalf("parse Cargo.toml: %v", err)
	}
	if got := dependencyNames(deps); !slices.Equal(got, []string{"flagged"}) {
		t.Fatalf("unexpected deps: got %v want [flagged]", got)
	}
}

func TestParseCargoLock(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "Cargo.lock")
	data := `
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c8e3592472072e6e22e0a54d5904d9febf8508f65fb8552499a1abc7d1078c3a"

[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.77"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "from-git"
version = "0.3.0"
source = "git+https://example.com/from-git.git#abc123"
`

	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write Cargo.lock: %v", err)
	}

	deps, err := parseCargoLock(path)
	if err != nil {
		t.Fatalf("parse Cargo.lock: %v", err)
	}

	got := dependencyNameVersions(deps)
	want := []string{"from-git@0.3.0", "serde@1.0.210", "syn@1.0.109", "syn@2.0.77"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected deps: got %v want %v", got, want)
	}
}

func writeTestFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()

	for name, data := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("create %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func dependencyNames(deps []dependencyRef) []string {
	names := make([]string, 0, len(deps))
	for _, dep := range deps {
		names = append(names, dep.Name)
	}
	return names
}

func dependencyNameVersions(deps []dependencyRef) []string {
	names := make([]string, 0, len(deps))
	for _, dep := range deps {
		names = append(names, dep.Name+"@"+dep.Version)
	}
	return names
}

func dependencyVersions(deps []dependencyRef) map[string]string {
	versions := make(map[string]string, len(deps))
	for _, dep := range deps {
		versions[dep.Name] = dep.Version
	}
	return versions
}

func dependencyVersionSpecs(deps []dependencyRef) map[string]string {
	versions := make(map[string]string, len(deps))
	for _, dep := range deps {
		versions[dep.Name] = dep.VersionSpec
	}
	return versions
}
