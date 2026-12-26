# package-checker

`package-checker` scans package manifests in a project directory against Socket supply-chain attack campaign packages and the malicious package reports published on [osv.dev](https://osv.dev).

Supported manifests:

- npm: `package.json`, `package-lock.json`
- Python/PyPI: `pyproject.toml`, `requirements.txt`
- Go modules: `go.mod`
- PHP/Composer: `composer.json`, `composer.lock`
- Rust/Cargo: `Cargo.toml`, `Cargo.lock`

When a project has `node_modules`, `package-checker` also scans installed npm package roots under `node_modules/<package>` and `node_modules/@scope/<package>`. It does not recursively walk nested dependency trees.

Release builds publish Linux packages (`.deb`, `.rpm`, Arch package artifact), macOS `.pkg` installers for Intel and Apple Silicon, and standalone Windows `.exe` artifacts.

CI also cross-compiles the release targets for Linux, macOS Intel, macOS Apple Silicon, and Windows to catch portability regressions before release tags are cut.

Build all release archives and native packages locally without publishing them:

```bash
make snapshot
```

The snapshot target uses the version reported by the program for package metadata without creating a Git tag. Published releases continue to derive their version from the release tag.

## Usage

```bash
package-checker --dir /path/to/project
```

Override the cache file location when needed:

```bash
package-checker --dir /path/to/project --cache-file /tmp/package-checker-feed.json
```

Scan without contacting osv.dev:

```bash
package-checker --dir /path/to/project --no-osv
```

Install the latest stable GitHub release and exit:

```bash
package-checker --self-update
```

Release builds check for updates at most once every 24 hours before scanning. Use `--no-self-update` to skip that check for one invocation. Development builds created without release commit and build-date metadata never check for or install updates.

## Self-update

The updater reads the latest stable release from `L1ghtn1ng/package-checker`, selects an exact artifact for the current operating system and architecture, and verifies its GitHub-provided SHA-256 digest and size before installation. Supported release targets are Linux, macOS, and Windows on `amd64` and `arm64`.

Package-managed installations remain package-managed: Debian, RPM, Arch Linux, and macOS package installations use their native package or installer command, requesting `sudo` when required. Standalone Linux and macOS archives are extracted to a private temporary file and replace the resolved executable atomically with rollback on verification failure. Windows executable updates use a side-by-side backup because a running executable can remain locked; any backup that cannot be removed immediately is cleaned up on the next invocation.

Both the candidate and installed binary must report the requested release version. Updates only move to a strictly greater stable version, and the running process is never restarted after installation—the new binary is used on the next invocation. These checks prevent development builds, stale releases, and a newly installed binary from entering an update loop.

## OSV malicious packages

Every scan also looks up the project's dependencies through the [osv.dev API](https://google.github.io/osv.dev/api/) and reports the ones with a `MAL-` record from the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) database, with a link to the advisory. Ordinary vulnerabilities (CVE, GHSA and similar) are not reported.

- **What is sent:** the names of the project's dependencies, and their versions when pinned, go to `api.osv.dev`. This includes packages from private registries. Use `--no-osv` if those names must not leave your machine. npm workspace, `file:`, `link:` and `portal:` packages are not sent.
- **Pinned dependencies** match when osv.dev lists that exact version as malicious.
- **Unpinned npm and Python dependencies** match only when every version of the package is malicious. A range that merely allows a malicious version is not reported, so scan a lockfile or `node_modules` for precise results. Composer and Cargo constraints match any malicious version they allow.
- **Private packages** are looked up by name, so one that shares its name with a malicious public package can be reported.
- **Caching:** answers are cached for 6 hours next to the Socket feed cache (`malicious-feed-osv.json` by default, or the `--cache-file` name with `-osv` added), and only packages without a current answer are looked up. A package reported as malicious after it was cached is therefore not flagged until its entry expires; delete the file to check everything again.
- **Failures:** if osv.dev cannot be reached, cached answers up to 7 days old are used with a warning. If some packages have no such answer and nothing malicious was found, the scan exits with code `2` instead of reporting a clean result. Matches that were found are still reported with exit code `1`, along with a warning.

## Notes

The default feed uses Socket's public supply-chain attack package API. The scanner starts at campaign `16`, tolerates sparse campaign IDs before the known `/25/packages` feed, and stops after three consecutive `404 Not Found` responses once that range is covered.

Socket campaign entries can include package versions. When an entry has a version, `package-checker` only reports a match when the manifest contains the same exact pinned version. Entries without a version match by package name.

Composer and Cargo version constraints are the exception: a flagged version also matches when the declared requirement would allow it (for example `serde = "1.0"` in `Cargo.toml` allows `1.0.5`), because the package manager could resolve to that version. `Cargo.lock` gives the resolved versions and is the more precise source. Crate names match case-insensitively with `-` and `_` treated as equivalent, as on crates.io. Git dependencies and `workspace = true` dependencies with no version in the scanned `Cargo.toml` match any flagged version of the crate. Entries in `[workspace.dependencies]` are only checked when the root package or a workspace member inherits them (crates listed in `[workspace] members` plus in-tree path dependencies, as Cargo treats them), so unused declarations are not reported. Workspace members and `path` dependencies are local code and are not checked.

Generally, this tool is intended to be used as a pre-release check to ensure that no known malicious packages are being used in your project.

As there are malicious packages in the feed, this tool should be used as part of a comprehensive security strategy and not relied upon as the sole method of package security.
It gives a quick indication of whether a package is malicious and can help identify potential security risks early in the development process.
and is a good 2nd line of defense against malicious packages, as there are loads of new packages being published every day that are getting flagged as malicious.
so its hard to keep up with all of them. This tool is a good way to keep up with the malicious packages as much as possible.

## Binary hardening

All builds are position-independent, exclude cgo (so no C code is linked in), and use `-trimpath` so that they contain no local build paths. In addition:

- **Linux:** full RELRO (`GNU_RELRO` with `BIND_NOW`), a non-executable stack, and no segment that is both writable and executable.
- **macOS:** PIE with a non-executable stack.
- **Windows:** high-entropy ASLR and DEP.

`internal/checkhardening` verifies these properties. CI runs it for every target, and a release fails before publishing if a binary does not pass. Run `make check-hardening` to check local builds.

Go has no link-time optimisation (LTO) switch: its linker always works on the whole program and drops unreachable code. Control-flow protections such as Intel CET, Windows CFG and Arm PAC/BTI are not available in the Go toolchain.

## Dependencies
Requires Go 1.27.x to build from source

This tool only uses a 3rd party library to support toml based configuration files
github.com/pelletier/go-toml/v2 other than that its all golang standard library as golang does not have support for toml built in.
