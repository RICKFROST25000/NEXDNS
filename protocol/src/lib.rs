//! Shared NEXDNS protocol primitives.
//!
//! This crate deliberately contains no socket runtime or Android-specific code.
//! Client and server implementations will depend on the same codec and frame rules.

pub mod ack;
pub mod adaptive_transport;
pub mod crypto;
pub mod dns;
pub mod fragment;
pub mod frame;
pub mod qname;
pub mod recovery;

pub use frame::{Frame, FrameError, FrameKind, MAX_LANES, PROTOCOL_VERSION};
