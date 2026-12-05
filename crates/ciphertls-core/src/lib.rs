//! CipherTLS Core deterministic engine (`M6.1` reference + `M6.2` bridge + `M0.2` corpus + `M0.4` host stack).
//!
//! Zero third-party dependencies, zero NL/model runtime requirements.

pub mod bridge;
pub mod corpus;
pub mod host;
pub mod reference;

pub use ciphertls_schema as schema;
