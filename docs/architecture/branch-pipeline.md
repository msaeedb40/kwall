# GitHub Branch Promotion Pipeline

kWALL uses a simple three-branch workflow so changes are tested and security-scanned before they ever reach production. These rules are enforced automatically by GitHub Actions.

```mermaid
flowchart LR
  WORKS["works (Development)"] -->|"Allowed PR"| SEC["securitycheck (Security & CI Gate)"]
  SEC -->|"Allowed PR"| MAIN["main (Production)"]
  WORKS -.->|"Blocked by branch-policy.yml"| MAIN
```

---

## The Three Branches

| Branch | Role | Where PRs Come From | Where PRs Can Go |
|---|---|---|---|
| `works` | Day-to-day feature and bugfix work | Feature branches | `securitycheck` only (**never directly to `main`**) |
| `securitycheck` | Security gate, dependency audits, and full CI validation | `works` only | `main` only |
| `main` | Production-ready releases | `securitycheck` only | — |

---

## Branch Policy Enforcement (`branch-policy.yml`)

Whenever a pull request targeting `securitycheck` or `main` is opened, updated, reopened, or edited, [.github/workflows/branch-policy.yml](../../.github/workflows/branch-policy.yml) checks the source branch:

- `works → securitycheck` is **allowed**.
- `securitycheck → main` is **allowed**.
- Every other transition—including `works → main`—**fails immediately**.

---

## Continuous Integration (`ci.yml`)

Every push to `works`, `securitycheck`, or `main`—and every pull request to `securitycheck` or `main`—runs [.github/workflows/ci.yml](../../.github/workflows/ci.yml):

| CI Job | What It Checks |
|---|---|
| `rust-checks` | Formatting (`cargo fmt --check`), Clippy (`-D warnings`), and tests for both the root Rust workspace and `kwall-operator`. |
| `ebpf-checks` | Tests `kwall-ebpf-events`, `kwall-ebpf-maps`, `kwall-ebpf-verifier`, and `kwall-ebpf-loader`, then runs `kwall-cli preflight` to report host kernel/BTF capabilities. |
| `sast` | Confirms zero `unsafe` code in the root Rust workspace (`-F unsafe-code`), zero explicit `any` in `kwall-secobs/src/`, and zero `localStorage` usage in `kwall-secobs/src/`. |
| `sca` | Audits Rust crates with `rustsec/audit-check@v2` and audits npm packages with `npm audit --audit-level=high` in `kwall-secobs`. |
| `secret-scan` | Runs Gitleaks across the full git history to catch accidentally committed secrets. |
| `build` | After `rust-checks` and `ebpf-checks` pass, builds the Rust workspace and runs a production Angular build (`npm ci && npm run build`). |

---

## Running Checks Locally

Run the same checks on your machine before pushing:

```bash
# Format, Clippy, and tests for the root Rust workspace (via Makefile)
make check

# Checks for the Kubernetes operator workspace
cargo fmt --all --manifest-path kwall-operator/Cargo.toml -- --check
cargo clippy --manifest-path kwall-operator/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path kwall-operator/Cargo.toml --workspace

# Production build for the Angular dashboard
cd kwall-secobs && npm run build
```
