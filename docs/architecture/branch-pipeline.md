# GitHub Workflows & Branch Promotion Pipeline

kWALL uses a three-branch promotion model plus five hardened GitHub Actions workflows under [.github/workflows/](../../.github/workflows/). Every workflow uses least-privilege `permissions: contents: read` (elevated only for publishing GitHub Releases), `concurrency` cancellation, and explicit `timeout-minutes`.

```mermaid
flowchart LR
  WORKS["works (Development)"] -->|"Allowed PR"| SEC["securitycheck (Security & CI Gate)"]
  SEC -->|"Allowed PR"| MAIN["main (Production)"]
  WORKS -.->|"Blocked by branch-policy.yml"| MAIN
```

---

## 1. Branch Roles

| Branch | Role | Where PRs Come From | Where PRs Can Go |
|---|---|---|---|
| `works` | Day-to-day feature and bugfix work | Feature branches | `securitycheck` only (**never directly to `main`**) |
| `securitycheck` | Security gate, dependency audits, and full CI validation | `works` only | `main` only |
| `main` | Production-ready releases | `securitycheck` only | — |

---

## 2. All 5 GitHub Actions Workflows

| Workflow | File | Triggers | What It Does |
|---|---|---|---|
| `kwall-branch-policy` | [branch-policy.yml](../../.github/workflows/branch-policy.yml) | PRs targeting `securitycheck` / `main`, plus manual `workflow_dispatch` (`head_ref`, `base_ref`) | Enforces `works → securitycheck` and `securitycheck → main`; rejects direct `works → main` PRs. |
| `kwall-ci` | [ci.yml](../../.github/workflows/ci.yml) | Push to `works`, `securitycheck`, `main`; PRs to `securitycheck`, `main` | Full CI gate with Rust (`Swatinem/rust-cache@v2`) and npm caching. |
| `kwall-test` | [kwall-test.yml](../../.github/workflows/kwall-test.yml) | Push/PR on `works`, `securitycheck`, `main`; `workflow_dispatch` | Focused test suite across Rust, eBPF/CLI, `kwall-secobs`, Helm, and YAML validation. |
| `kwall-helm` | [kwall-helm.yml](../../.github/workflows/kwall-helm.yml) | Push/PR touching `deployments/kwall-helm/**`, `infrastructure/**`, or `kwall-helm.yml`; `workflow_dispatch` | Strict `helm lint`, template rendering, YAML/JSON schema checks, and chart packaging (`*.tgz`). |
| `kwall-release` | [release.yml](../../.github/workflows/release.yml) | Tag push `v*.*.*`, or manual `workflow_dispatch` (default `v1.0.0`) | Validates semver, builds Rust & `kwall-secobs` artifacts, generates `install.sh` + `SHA256SUMS.txt`, and publishes the GitHub Release. |

---

## 3. `kwall-ci` Jobs Breakdown

| Job | Timeout | Checks |
|---|---|---|
| `rust-checks` | 30m | `cargo fmt --check`, `cargo clippy -- -D warnings`, and `cargo test` for both root workspace and `kwall-operator` (cached with `Swatinem/rust-cache@v2`). |
| `ebpf-checks` | 15m | Tests `kwall-ebpf-events`, `kwall-ebpf-maps`, `kwall-ebpf-verifier`, and `kwall-ebpf-loader`, then runs `kwall-cli preflight`. |
| `sast` | 15m | Confirms zero `unsafe` code (`-F unsafe-code`), zero explicit `any` in `kwall-secobs/src/`, and zero `localStorage` usage in `kwall-secobs/src/`. |
| `sca` | 15m | Runs `rustsec/audit-check@v2` (respects [.cargo/audit.toml](../../.cargo/audit.toml)) and `npm audit --audit-level=high` in `kwall-secobs` (cached npm). |
| `secret-scan` | 10m | Runs `gitleaks/gitleaks-action@v2` with `fetch-depth: 0` (respects [.gitleaks.toml](../../.gitleaks.toml)). |
| `build` | 30m | Depends on `rust-checks` and `ebpf-checks`; builds the Rust workspace and runs `npm ci && npm run build` in `kwall-secobs`. |

---

## 4. `kwall-release` (`v1.0.0`) & `install.sh`

When a `v*.*.*` tag (e.g. `v1.0.0`) is pushed:
1. **`validate-version`** confirms `^v[0-9]+\.[0-9]+\.[0-9]+$`.
2. **`build-rust`** compiles release binaries (`kwall-agent`, `kwall-server`, `kwall-api`, `kwall-cli`) + `kwall-operator` and archives `kwall-${VERSION}-linux-x86_64.tar.gz`.
3. **`build-secobs`** builds the production Angular bundle and archives `kwall-secobs-${VERSION}.tar.gz`.
4. **`github-release`** generates **`install.sh`** (verifies checksums, installs binaries to `/usr/local/bin`, writes safe default `/etc/kwall/kwall.toml` in `audit` mode, validates config, runs `kwall-cli preflight`), creates **`SHA256SUMS.txt`**, and publishes the GitHub Release with installation instructions.

---

## 5. Running Checks Locally

```bash
# Format, Clippy, and tests for the root Rust workspace (via Makefile)
make check

# Checks for the Kubernetes operator workspace
cargo fmt --all --manifest-path kwall-operator/Cargo.toml -- --check
cargo clippy --manifest-path kwall-operator/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path kwall-operator/Cargo.toml --workspace

# RustSec dependency audit (reads .cargo/audit.toml)
cargo audit --no-fetch

# Production build for the Angular dashboard
cd kwall-secobs && npm run build
```
