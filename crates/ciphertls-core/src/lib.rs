//! CipherTLS Core deterministic engine (`M6` reference+bridge, `M0` corpus+host+chain check).
//!
//! Zero third-party dependencies, zero NL/model runtime requirements.

pub mod bridge;
pub mod check;
pub mod corpus;
pub mod embedded;
pub mod host;
pub mod reference;

pub use ciphertls_schema as schema;
