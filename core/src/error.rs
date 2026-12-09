//! The one error type used across core.
//!
//! Deliberately HTTP-agnostic: no status codes, no Axum types. In Step 8
//! the server wraps this in a newtype that implements Axum's `IntoResponse`
//! and decides HTTP statuses there — core never knows about HTTP.

use thiserror::Error;

#[derive(Debug, PartialEq, Error)]
pub enum AppError {
    /// Caller-supplied input failed validation (bad name, version, ...).
    /// Returned before anything touches the database or the network.
    #[error("validation failed: {0}")]
    Validation(String),

    /// The thing you asked for does not exist.
    #[error("not found: {0}")]
    NotFound(String),

    /// SQLite/SQLx failure, message preserved from the source error.
    #[error("database error: {0}")]
    Database(String),

    /// A request to an external feed (KEV/OSV) failed.
    #[error("network error: {0}")]
    Network(String),

    /// External data arrived but could not be understood.
    #[error("parse error: {0}")]
    Parse(String),
}
