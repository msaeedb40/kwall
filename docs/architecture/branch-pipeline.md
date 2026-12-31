# KWALL GitHub Branch Pipeline

## Branches

| Branch | Role | Description |
|---|---|---|
| `works` | Development | Feature development, bug fixes and improvements |
| `securitycheck` | Security validation | Automated security scanning, testing and code review |
| `main` | Production | Stable and verified KWALL releases |

## Permitted Pull Request Transitions

- `works` → `securitycheck` (allowed)
- `securitycheck` → `main` (allowed)
- `works` → `main` (**forbidden** — enforced by `.github/workflows/branch-policy.yml`)
- Any other source branch → `securitycheck` or `main` (**forbidden**)

## Enforcement Workflows

- [branch-policy.yml](../../.github/workflows/branch-policy.yml) — validates PR source and target branch pairs on `opened`, `synchronize`, `reopened`, and `edited`.
- [ci.yml](../../.github/workflows/ci.yml) — runs Rust Tests, Clippy, SAST, SCA, Secret Scan (Gitleaks), eBPF Checks, and full Rust + Angular builds.

## Recommended GitHub Branch Protection Settings

Configure on GitHub (**Settings → Branches → Branch protection rules**) for both `securitycheck` and `main`:

1. Require a pull request before merging.
2. Require status checks to pass before merging:
   - `Enforce Permitted PR Source Branch`
   - `Rust Format, Clippy & Tests`
   - `eBPF Preflight & ABI Checks`
   - `SAST (Rust & TypeScript Strictness)`
   - `SCA (Dependency Vulnerability Audit)`
   - `Secret Scan (Gitleaks)`
   - `Build (Rust & Angular SecObs)`
3. Do not allow bypassing the above settings.
4. Restrict direct pushes to `securitycheck` and `main`.
