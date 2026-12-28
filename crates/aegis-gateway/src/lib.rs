//! Aegis zero-trust gateway primitives. The public API is intentionally small:
//! callers compose the seven gates and fail closed on every error.
pub mod audit;
pub mod config;
pub mod egress;
pub mod firewall;
pub mod gates;
pub mod gateway;
pub mod red_button;
pub mod sandbox_ffi;
pub mod scanner;
pub mod transport;

pub use gates::{IngressLimiter, Provenance, TaintLevel};
