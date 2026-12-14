# Release notes — v0.8.4 (Go 1.26.12 + klauspost/compress 1.20.2)

**Date:** 2026-12-14  
**Tag:** `v0.8.4`  
**Baseline:** continues `v0.8.3`  
**Merge commits:** [PR #40](https://github.com/hilather/go-jenkins-mcp/pull/40) (Go 1.26.11 and `klauspost/compress` v1.20.2; #41 folded into #40) · [PR #43](https://github.com/hilather/go-jenkins-mcp/pull/43) (rockylinux:9 CI PATH; distro golang RPM not installed) · [PR #44](https://github.com/hilather/go-jenkins-mcp/pull/44) (Go 1.26.12)

> Default pilot remains **read-only** local stdio. Admin HTTP (`jenkins-mcp admin serve`) and admin MCP stay **opt-in**. Mutations stay **off** unless `--allow-mutations`.

## Highlights

### Go toolchain 1.26.10 → 1.26.11 (PR #40)

Go 1.26.11 includes security fixes to cgo, the go command, the compiler, the linker and net/http. [#40](https://github.com/hilather/go-jenkins-mcp/pull/40) moves `go.mod` to `go 1.26.11`, the CI Rocky fallback tarball to `go1.26.11`, `deploy/gateway` and `deploy/local` to `golang:1.26.11-bookworm`, `testdata/oauth-lab` to `golang:1.26.11-alpine`, and `CONTRIBUTING.md` and `docs/getting-started/local-native.md`.

### `klauspost/compress` v1.18.7 → v1.20.2 (PR #41 folded into #40)

The same squash also moves the direct require `github.com/klauspost/compress` from v1.18.7 to v1.20.2 and updates `go.sum`, for [GO-2026-6865](https://pkg.go.dev/vuln/GO-2026-6865) (panic on two-block frames). Keystone asked that #41 be folded into #40 so the toolchain bump did not land with a known-red govulncheck. No `.go` source, CLI flag, config schema, or admin SPA change; the committed `internal/admin/uiembed` is untouched.

### Go toolchain 1.26.11 → 1.26.12 (PR #44)

go1.26.11 is affected by five Go standard-library advisories fixed in go1.26.12: [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052), [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051), [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049), [GO-2026-7039](https://pkg.go.dev/vuln/GO-2026-7039) and [GO-2026-7037](https://pkg.go.dev/vuln/GO-2026-7037). [#44](https://github.com/hilather/go-jenkins-mcp/pull/44) moves `go.mod` to `go 1.26.12`, the CI Rocky fallback tarball to `go1.26.12`, `deploy/gateway` and `deploy/local` to `golang:1.26.12-bookworm`, `testdata/oauth-lab` to `golang:1.26.12-alpine`, and `CONTRIBUTING.md` and `docs/getting-started/local-native.md`. No `.go` source, CLI flag, config schema, or admin SPA change; the committed `internal/admin/uiembed` is untouched.

### CI: rockylinux:9 job PATH (PR #43)

[#43](https://github.com/hilather/go-jenkins-mcp/pull/43) is CI-only. Squash `e9836af` on master sets the `lint-test-build` rocky9 container `PATH` to `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` when `matrix.container` is set, because current `rockylinux:9` (digest `03303863`, rebuilt 2026-11-13, per the workflow comment) ships no `PATH` in the image config. After `Setup Go (container fallback pin)` appends `$GITHUB_PATH`, later `shell: bash` steps could not find bash. The ubuntu matrix cell is unchanged and still runs on the host. The container package step no longer installs the distro `golang` RPM (the committed comment calls that RPM currently 1.27.4 and immediately shadowed). It installs `git`, `make`, `tar`, `gzip`, and `which` only. No runtime, CLI, config schema, admin SPA, or operator change.

## Breaking / migration

| Change | Operator action |
|--------|-----------------|
| Go build floor `1.26.10` → `1.26.12` | Build and image builds need Go **1.26.12+** (`go.mod`). No runtime change. |
| `klauspost/compress` v1.18.7 → v1.20.2 | Rebuild against this module set. No operator-visible API or flag change. |

## Security / residual honesty

Residuals from [v0.8.3](https://github.com/hilather/go-jenkins-mcp/blob/v0.8.3/docs/release/RELEASE_NOTES_v0.8.3.md) are unchanged, except that GO-2026-6865 is addressed by the compress bump above, and GO-2026-7052, GO-2026-7051, GO-2026-7049, GO-2026-7039 and GO-2026-7037 are addressed by the Go 1.26.12 bump above.

## Gates checklist (REL-002 lite)

| Gate | Evidence | Status for this cut |
|------|----------|---------------------|
| Release notes current | This file. Tag workflow resolves `docs/release/RELEASE_NOTES_${TAG}.md` and fails if missing. | Required before tag |
| `make fmt` / `make lint` / `make test` | CI `lint-test-build` on tip SHA | Required |
| `make docs-check` | Docs job / local | Required |
| `make admin-ui-check` | CI `admin-ui` | Required |

## See also

- Previous: [RELEASE_NOTES_v0.8.3.md](https://github.com/hilather/go-jenkins-mcp/blob/v0.8.3/docs/release/RELEASE_NOTES_v0.8.3.md)
