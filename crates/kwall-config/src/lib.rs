//! Configuration loading and validation for kWALL (TOML / YAML).
//!
//! Defaults are secure-by-default: audit enforcement mode, manual approval for automated
//! blocking, bounded queues, and RBAC-only authorization. Fixed-width integer types only.

use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

/// Enforcement mode for security policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    #[default]
    Audit,
    Enforce,
}

/// Top-level kWALL configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KwallConfig {
    pub node_name: String,
    #[serde(default)]
    pub enforcement: EnforcementConfig,
    #[serde(default)]
    pub pipeline: PipelineConfig,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub rbac: RbacConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementConfig {
    #[serde(default)]
    pub mode: EnforcementMode,
    /// Defaults to `false` so automated blocking requires explicit opt-in.
    #[serde(default)]
    pub automatic_blocking: bool,
    /// Fail-safe behavior when the user-space daemon is temporarily unavailable.
    #[serde(default = "default_true")]
    pub fail_safe_kernel_enforcement: bool,
}

impl Default for EnforcementConfig {
    fn default() -> Self {
        Self {
            mode: EnforcementMode::Audit,
            automatic_blocking: false,
            fail_safe_kernel_enforcement: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineConfig {
    /// Bounded queue capacity for incoming ring-buffer events.
    pub ring_buffer_queue_capacity: u32,
    /// Maximum events processed per batch.
    pub batch_size: u32,
    /// Drop low-priority telemetry first under backpressure.
    #[serde(default = "default_true")]
    pub prioritize_security_events: bool,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            ring_buffer_queue_capacity: 16_384,
            batch_size: 256,
            prioritize_security_events: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiConfig {
    pub bind_address: String,
    pub port: u16,
    pub request_timeout_ms: u64,
    pub metrics_port: u16,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind_address: "127.0.0.1".to_owned(),
            port: 8080,
            request_timeout_ms: 10_000,
            metrics_port: 9090,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub oidc_issuer: Option<String>,
}

impl Default for RbacConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            oidc_issuer: None,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Errors returned when loading or validating kWALL configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("unsupported config file extension: {0}")]
    UnsupportedFormat(String),
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("failed to parse YAML config: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

impl KwallConfig {
    /// Load configuration from a `.toml`, `.yaml`, or `.yml` file and validate it.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let cfg = match ext {
            "toml" => Self::from_toml_str(&raw)?,
            "yaml" | "yml" => Self::from_yaml_str(&raw)?,
            other => return Err(ConfigError::UnsupportedFormat(other.to_owned())),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_yaml_str(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_yaml_ng::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Enforce secure defaults and bounded queue invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.node_name.trim().is_empty() {
            return Err(ConfigError::Validation(
                "node_name must not be empty".to_owned(),
            ));
        }
        if self.pipeline.ring_buffer_queue_capacity == 0 {
            return Err(ConfigError::Validation(
                "pipeline.ring_buffer_queue_capacity must be greater than zero".to_owned(),
            ));
        }
        if self.pipeline.batch_size == 0
            || self.pipeline.batch_size > self.pipeline.ring_buffer_queue_capacity
        {
            return Err(ConfigError::Validation(
                "pipeline.batch_size must be in 1..=ring_buffer_queue_capacity".to_owned(),
            ));
        }
        if self.api.port == 0 || self.api.metrics_port == 0 {
            return Err(ConfigError::Validation(
                "api.port and api.metrics_port must be non-zero".to_owned(),
            ));
        }
        if !self.rbac.enabled {
            return Err(ConfigError::Validation(
                "rbac.enabled must remain true (secure default)".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_defaults_are_secure() -> Result<(), ConfigError> {
        let cfg = KwallConfig::from_toml_str("node_name = \"linux-01\"\n")?;
        assert_eq!(cfg.enforcement.mode, EnforcementMode::Audit);
        assert!(!cfg.enforcement.automatic_blocking);
        assert!(cfg.enforcement.fail_safe_kernel_enforcement);
        assert!(cfg.rbac.enabled);
        assert_eq!(cfg.pipeline.ring_buffer_queue_capacity, 16_384);
        Ok(())
    }

    #[test]
    fn yaml_parses_and_rejects_disabled_rbac() {
        let yaml = r#"
node_name: linux-02
rbac:
  enabled: false
"#;
        let err = KwallConfig::from_yaml_str(yaml);
        assert!(matches!(err, Err(ConfigError::Validation(_))));
    }

    #[test]
    fn rejects_invalid_batch_size() {
        let toml = r#"
node_name = "linux-03"
[pipeline]
ring_buffer_queue_capacity = 64
batch_size = 128
"#;
        let err = KwallConfig::from_toml_str(toml);
        assert!(matches!(err, Err(ConfigError::Validation(_))));
    }
}
