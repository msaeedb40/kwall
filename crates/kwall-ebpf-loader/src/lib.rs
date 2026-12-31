//! eBPF program lifecycle management, fallback planning, and attachment tracking.
//!
//! Integrates with `kwall-ebpf-verifier` preflight checks to gracefully degrade
//! (for example, `fentry` -> `kprobe`) when host kernel capabilities differ.

use kwall_ebpf_verifier::{HookKind, PreflightReport};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Lifecycle state of an eBPF program managed by `kwall-agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramState {
    Unloaded,
    Loaded,
    Attached,
    Degraded,
    Failed,
}

/// Desired program specification for the loader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramSpec {
    pub name: String,
    pub preferred_hook: HookKind,
    pub fallback_hook: Option<HookKind>,
    pub critical: bool,
}

/// Resolved attachment plan after preflight verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentPlan {
    pub name: String,
    pub selected_hook: HookKind,
    pub used_fallback: bool,
}

/// Errors produced during eBPF lifecycle planning or loading.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LoaderError {
    #[error("required eBPF program `{program}` has no supported hook (preferred: {preferred:?})")]
    UnsupportedRequiredHook {
        program: String,
        preferred: HookKind,
    },
    #[error("eBPF program `{program}` failed to load: {reason}")]
    LoadFailed { program: String, reason: String },
}

/// Computes a safe attachment plan for each program against the host preflight report.
pub fn plan_attachments(
    specs: &[ProgramSpec],
    preflight: &PreflightReport,
) -> Result<Vec<AttachmentPlan>, LoaderError> {
    let mut plans = Vec::with_capacity(specs.len());
    for spec in specs {
        if preflight.is_hook_recommended(spec.preferred_hook) {
            plans.push(AttachmentPlan {
                name: spec.name.clone(),
                selected_hook: spec.preferred_hook,
                used_fallback: false,
            });
            continue;
        }
        if let Some(fallback) = spec.fallback_hook {
            if preflight.is_hook_recommended(fallback) {
                plans.push(AttachmentPlan {
                    name: spec.name.clone(),
                    selected_hook: fallback,
                    used_fallback: true,
                });
                continue;
            }
        }
        if spec.critical {
            return Err(LoaderError::UnsupportedRequiredHook {
                program: spec.name.clone(),
                preferred: spec.preferred_hook,
            });
        }
    }
    Ok(plans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_ebpf_verifier::KernelVersion;

    #[test]
    fn falls_back_from_fentry_to_kprobe_without_btf() -> Result<(), LoaderError> {
        let preflight = PreflightReport::from_facts(
            Some(KernelVersion {
                major: 6,
                minor: 1,
                patch: 0,
            }),
            false,
            false,
        );
        let specs = vec![ProgramSpec {
            name: "process_exec".to_owned(),
            preferred_hook: HookKind::Fentry,
            fallback_hook: Some(HookKind::Kprobe),
            critical: true,
        }];
        let plans = plan_attachments(&specs, &preflight)?;
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].selected_hook, HookKind::Kprobe);
        assert!(plans[0].used_fallback);
        Ok(())
    }

    #[test]
    fn skips_optional_lsm_when_unavailable() -> Result<(), LoaderError> {
        let preflight = PreflightReport::from_facts(
            Some(KernelVersion {
                major: 6,
                minor: 1,
                patch: 0,
            }),
            true,
            false,
        );
        let specs = vec![ProgramSpec {
            name: "lsm_file_open".to_owned(),
            preferred_hook: HookKind::Lsm,
            fallback_hook: None,
            critical: false,
        }];
        let plans = plan_attachments(&specs, &preflight)?;
        assert!(plans.is_empty());
        Ok(())
    }
}
