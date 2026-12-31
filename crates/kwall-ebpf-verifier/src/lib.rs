//! Preflight compatibility checks and diagnostics for kWALL eBPF programs.
//!
//! Note: The Linux kernel eBPF verifier remains the authoritative security boundary.
//! This crate performs preflight checks only (kernel version, BTF availability, hook support)
//! and never attempts to replace the kernel verifier.

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Default Linux kernel BTF file path.
pub const DEFAULT_BTF_PATH: &str = "/sys/kernel/btf/vmlinux";

/// Parsed Linux kernel release (`major.minor.patch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KernelVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl KernelVersion {
    /// Minimum baseline kernel required for BPF Ring Buffer + modern CO-RE hooks.
    pub const MIN_RINGBUF: Self = Self {
        major: 5,
        minor: 8,
        patch: 0,
    };

    /// Baseline recommended LTS kernel for full fentry/fexit + LSM support.
    pub const RECOMMENDED_LTS: Self = Self {
        major: 5,
        minor: 15,
        patch: 0,
    };

    /// Parse a release string such as `"6.1.112-generic"` or `"7.0.0-56-generic"`.
    pub fn parse(release: &str) -> Option<Self> {
        let mut parts = release.split(['.', '-', '+']);
        let major = parts.next()?.parse::<u16>().ok()?;
        let minor = parts.next()?.parse::<u16>().ok()?;
        let patch = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

/// eBPF hook families probed during preflight checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookKind {
    Xdp,
    Tc,
    Tracepoint,
    Kprobe,
    Fentry,
    Uprobe,
    Cgroup,
    Lsm,
    PerfEvent,
}

/// Preflight compatibility report generated before loading eBPF programs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub kernel_version: Option<KernelVersion>,
    pub btf_available: bool,
    pub ringbuf_supported: bool,
    pub meets_lts_baseline: bool,
    pub fentry_supported: bool,
    pub lsm_bpf_supported: bool,
    pub warnings: Vec<String>,
}

impl PreflightReport {
    /// Inspect the current Linux host without requiring elevated privileges.
    pub fn inspect_host() -> Self {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok();
        let kernel_version = release
            .as_deref()
            .and_then(|s| KernelVersion::parse(s.trim()));
        let btf_available = Path::new(DEFAULT_BTF_PATH).exists();
        let lsm_list = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
        let lsm_bpf_supported = lsm_list.split(',').any(|entry| entry.trim() == "bpf");

        Self::from_facts(kernel_version, btf_available, lsm_bpf_supported)
    }

    /// Build a deterministic report from explicit facts (ideal for unit tests).
    pub fn from_facts(
        kernel_version: Option<KernelVersion>,
        btf_available: bool,
        lsm_bpf_supported: bool,
    ) -> Self {
        let mut warnings = Vec::new();
        let ringbuf_supported = kernel_version.is_some_and(|v| v >= KernelVersion::MIN_RINGBUF);
        let meets_lts_baseline =
            kernel_version.is_some_and(|v| v >= KernelVersion::RECOMMENDED_LTS);
        let fentry_supported =
            btf_available && kernel_version.is_some_and(|v| v >= KernelVersion::MIN_RINGBUF);

        if kernel_version.is_none() {
            warnings.push("unable to determine kernel version".to_owned());
        } else if !ringbuf_supported {
            warnings.push("kernel older than 5.8; BPF Ring Buffer unavailable".to_owned());
        } else if !meets_lts_baseline {
            warnings.push("kernel older than recommended 5.15 LTS baseline".to_owned());
        }
        if !btf_available {
            warnings.push(
                "kernel BTF not found; fentry/fexit should fall back to kprobes/tracepoints"
                    .to_owned(),
            );
        }
        if !lsm_bpf_supported {
            warnings.push("BPF LSM is not enabled on this host".to_owned());
        }

        Self {
            kernel_version,
            btf_available,
            ringbuf_supported,
            meets_lts_baseline,
            fentry_supported,
            lsm_bpf_supported,
            warnings,
        }
    }

    /// Recommend whether the requested hook can be attached or should fall back.
    pub fn is_hook_recommended(&self, hook: HookKind) -> bool {
        match hook {
            HookKind::Fentry => self.fentry_supported,
            HookKind::Lsm => self.lsm_bpf_supported,
            HookKind::Xdp
            | HookKind::Tc
            | HookKind::Tracepoint
            | HookKind::Kprobe
            | HookKind::Uprobe
            | HookKind::Cgroup
            | HookKind::PerfEvent => self.kernel_version.is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_release_strings() {
        assert_eq!(
            KernelVersion::parse("7.0.0-56-generic"),
            Some(KernelVersion {
                major: 7,
                minor: 0,
                patch: 0
            })
        );
        assert_eq!(
            KernelVersion::parse("5.15.160"),
            Some(KernelVersion {
                major: 5,
                minor: 15,
                patch: 160
            })
        );
    }

    #[test]
    fn report_flags_missing_btf_and_recommends_fallback() {
        let report = PreflightReport::from_facts(
            Some(KernelVersion {
                major: 6,
                minor: 1,
                patch: 0,
            }),
            false,
            false,
        );
        assert!(report.ringbuf_supported);
        assert!(!report.fentry_supported);
        assert!(!report.is_hook_recommended(HookKind::Fentry));
        assert!(report.is_hook_recommended(HookKind::Kprobe));
    }
}
