# Release notes — v0.8.5 (rpm 6 packaging fix + fail-closed release assets)

**Date:** 2026-12-21  
**Tag:** `v0.8.5`  
**Baseline:** continues `v0.8.4`  
**Merge commits:** [PR #46](https://github.com/hilather/go-jenkins-mcp/pull/46) (rpm build on rpm 6; fail-closed release asset check)

> Default pilot remains **read-only** local stdio. Admin HTTP (`jenkins-mcp admin serve`) and admin MCP stay **opt-in**. Mutations stay **off** unless `--allow-mutations`.

## Highlights

### rpm packaging on rpm 6 and fail-closed release asset check (PR #46)

The v0.8.4 GitHub Release published 6 assets; v0.8.3 published 7. The missing asset was `jenkins-mcp-0.8.4-1.x86_64.rpm`. `ubuntu-latest` moved to ubuntu-26.04 (rpm 6.0.1). rpm 6 runs `find-debuginfo` in `%install`, which needs `eu-strip` from elfutils, and elfutils is not installed on the runner. `scripts/package-linux.sh` only warned (`warn: rpmbuild failed; tarball still available`) and exited 0, and the release step checked only the two tarballs, so the job stayed green.

[#46](https://github.com/hilather/go-jenkins-mcp/pull/46) adds `%global debug_package %{nil}` and `%global _enable_debug_packages 0` to the generated rpm spec so `find-debuginfo` does not run. v0.8.3 on rpm 4.18 also produced no debuginfo subpackage. rpm 6 compresses the payload with zstd instead of gzip; the #46 PR reports Rocky Linux 9 (rpm 4.16.1.3) reads it.

The same change replaces the two tarball checks in `.github/workflows/release.yml` with a check of the full 7-asset set (amd64 and arm64 tarballs, amd64 and arm64 debs, `jenkins-mcp-<version>-1.x86_64.rpm`, `SHA256SUMS`, `BUILD_INFO`). A missing asset prints `::error::missing release asset ...` and fails the job before the release is published. `package-linux.sh` keeps its warning on purpose because the arm64 pass cannot build an rpm on the amd64 runner and no arm64 rpm is expected.

Release tooling only: no runtime, CLI flag, config schema, admin SPA, or operator change. The existing v0.8.4 release is unchanged (still 6 assets); the next tag picks up the fix.

## Breaking / migration

| Change | Operator action |
|--------|-----------------|
| None | No operator action. |

## Security / residual honesty

Residuals from [v0.8.4](https://github.com/hilather/go-jenkins-mcp/blob/v0.8.4/docs/release/RELEASE_NOTES_v0.8.4.md) are unchanged.

## Gates checklist (REL-002 lite)

| Gate | Evidence | Status for this cut |
|------|----------|---------------------|
| Release notes current | This file. Tag workflow resolves `docs/release/RELEASE_NOTES_${TAG}.md` and fails if missing. | Required before tag |
| `make fmt` / `make lint` / `make test` | CI `lint-test-build` on tip SHA | Required |
| `make docs-check` | Docs job / local | Required |
| `make admin-ui-check` | CI `admin-ui` | Required |

## See also

- Previous: [RELEASE_NOTES_v0.8.4.md](https://github.com/hilather/go-jenkins-mcp/blob/v0.8.4/docs/release/RELEASE_NOTES_v0.8.4.md)
