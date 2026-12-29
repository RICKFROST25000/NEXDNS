//! Shared NEXDNS protocol primitives.
//!
//! This crate deliberately contains no socket runtime or Android-specific code.
//! Client and server implementations will depend on the same codec and frame rules.

pub mod adaptive_transport;
pub mod crypto;
pub mod dns;
pub mod frame;
pub mod fragment;
pub mod qname;

pub use frame::{Frame, FrameError, FrameKind, MAX_LANES, PROTOCOL_VERSION};
