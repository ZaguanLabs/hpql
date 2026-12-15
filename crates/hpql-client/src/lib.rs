#![forbid(unsafe_code)]

//! Official async Rust client for `hpqld`.

use std::path::PathBuf;

/// Connection target for an `hpql` client.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Endpoint {
    /// Local Unix domain socket (lowest latency, preferred for co-located apps).
    UnixSocket(PathBuf),
    /// Secure TLS 1.3 TCP connection.
    Tls { host: String, port: u16 },
    /// Plaintext TCP connection (for trusted private networks only).
    InsecureTcp { host: String, port: u16 },
}

/// Client connection configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    pub endpoint: Endpoint,
    pub username: String,
    pub database: Option<String>,
}
