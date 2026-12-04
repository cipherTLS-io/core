//! CipherTLS Core deterministic engine (`M6.1` reference + `M6.2` bridge).
//!
//! Zero third-party dependencies, zero NL/model runtime requirements.

pub mod bridge;
pub mod reference;

pub use ciphertls_schema as schema;
