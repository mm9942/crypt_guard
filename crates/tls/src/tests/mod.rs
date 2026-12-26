//! In-crate tests: everything that needs a TLS session *before* the proof
//! (a man in the middle, a misconfigured rustls peer, raw frames), which
//! the public API deliberately cannot produce.

#[cfg(feature = "tokio")]
mod async_stall;
mod attacks;
mod fixes;
mod frames;
mod inspection;
mod support;
mod tls_negative;
