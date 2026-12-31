use serde::Serialize;

/// Serialize any structured observability record to JSON.
pub fn to_json_string<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    serde_json::to_string(value)
}
