// SPDX-License-Identifier: Apache-2.0

//! DNS cache library.
//!
//! Besides the DNS packet codec, the crate provides an embeddable caching
//! resolver through [`MudzServer`], configured by [`MudzConfig`]:
//!
//! ```no_run
//! use mudz::{MudzConfig, MudzServer};
//!
//! # async fn run() -> Result<(), mudz::MudzError> {
//! let config = MudzConfig::from_file("/etc/mudz/mudz.config.yml")?;
//! let server = MudzServer::new(config).await?;
//! server.run().await
//! # }
//! ```
//!
//! [`MudzConfig`] can also be built in code when the embedder stores its
//! configuration in another format: start from [`MudzConfig::default`] (or a
//! section's `new`) and assign the public fields. The structs are
//! `#[non_exhaustive]`, so struct-literal construction is intentionally not
//! available outside the crate.
//!
//! [`MudzServer::new`] validates the configuration, binds the listening
//! sockets and resolves configured secure-upstream hostnames, so an error
//! means nothing is listening. [`MudzServer::run`] then serves queries until
//! `SIGINT`/`SIGTERM`; embedders that own their shutdown path use
//! [`MudzServer::run_with_shutdown`] instead. Both take the server by value
//! and release the sockets before returning, so a configuration change is
//! handled by stopping the running server and creating a new one. Live
//! reconfiguration is not supported.
//!
//! DNS over HTTPS and DNS over TLS are independent Cargo features. Both are
//! enabled by default. A build without them uses only the plain UDP/TCP
//! resolver and omits the HTTP and TLS dependency stacks.

#[cfg(any(feature = "dns-over-https", feature = "dns-over-tls"))]
use std::sync::Arc;

mod bind;
#[cfg(any(feature = "dns-over-https", feature = "dns-over-tls"))]
mod bootstrap;
mod cache;
mod client;
mod config;
#[cfg(feature = "dns-over-https")]
mod doh;
mod endpoint;
mod error;
mod group;
mod header;
mod host;
mod listener;
mod notify;
mod packet;
mod record;
mod resolver;
mod retry;
mod server;
mod stream;
mod suspend;

/// Crypto provider shared by the DoT and DoH TLS clients.
///
/// The workspace selects `ring` as the rustls provider. rustls 0.23.48
/// deprecated the ring provider because it lacks post-quantum key exchange;
/// keep using it until the dependency chain migrates to `aws-lc-rs`.
#[cfg(any(feature = "dns-over-https", feature = "dns-over-tls"))]
#[allow(deprecated)]
pub(crate) fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub use self::{
    client::DnsUdpClient,
    config::{
        MudzConfig, MudzDohConfig, MudzFallbackConfig, MudzGroupConfig,
        MudzMainConfig,
    },
    error::{ErrorKind, MudzError},
    header::{DnsHeader, DnsResponseCode},
    notify::{MudzNotifier, MudzServerEvent},
    packet::{DnsPacket, DnsType},
    record::{
        DnsClass, DnsDomainName, DnsNameCompressionMap, DnsQuestion,
        DnsResourceRecord,
    },
    server::MudzServer,
};
