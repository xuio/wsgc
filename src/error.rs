use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WsgcError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("configuration error: {0}")]
    Config(String),

    #[error("policy safety violation: {0}")]
    SafetyViolation(String),

    #[error("detector failure ({detector}): {message}")]
    Detector { detector: String, message: String },

    #[error("quarantine error: {0}")]
    Quarantine(String),

    #[error("advice validation error: {0}")]
    Advice(String),

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

pub type Result<T> = std::result::Result<T, WsgcError>;
