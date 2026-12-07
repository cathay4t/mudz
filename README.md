# DNS cache daemon in Rust -- mudz

## Features

- Support DNS over UDP, TCP, HTTPs (DoH) and TLS (DoT). Upstream nameservers
  can be DoH URLs, bare IP addresses, or endpoints with a forced transport
  scheme:
  - `tls://IP[:port]` or `tls://hostname[:port]` - DNS over TLS only, no
    fallback. A hostname is verified through SNI and its DNS-name
    certificate SANs.
  - `tcp://IP[:port]` - DNS over TCP only, no fallback.
  - `udp://IP[:port]` - DNS over UDP only, no fallback.

  An IP endpoint can also pin the outgoing interface after the port:
  `192.168.0.1:53%eth0` or `[2001:db8::1]:53%eth0`. The upstream socket is
  bound to that interface, so its queries only leave through it.

  A bare IP address tries DoT (RFC 7858), then DNS over TCP (RFC 7766), then
  UDP when `dns-over-tls` is enabled. Without that feature it tries TCP and
  then UDP. An explicit port is used for every attempt; without one, DoT
  uses 853 and TCP/UDP use 53. A `tls://hostname` endpoint is resolved once
  at startup through the plain-IP nameservers in the `doh` section, which
  is mandatory when a hostname is used. The fallback of a bare IP address is
  unencrypted, so an on-path attacker can block DoT and force the plaintext
  transports; use `tls://hostname` or `tls://IP` to require DNS over TLS.
  The DoT probe result of a bare IP is remembered for the server lifetime
  and cleared when the embedder reports a network change or a resume, so
  reconnecting an upstream does not probe DoT again.
- Domain based DNS name server selecting.
- Embeddable: the whole cache server is a library crate.
- Pure rust code with memory safe guarantee.
- High performance.

DoH and DoT are independent Cargo features. Both are enabled by default.
Build without them to leave the HTTP and TLS dependency stacks out:

```bash
cargo build --release --no-default-features
cargo build --release --no-default-features --features dns-over-https
cargo build --release --no-default-features --features dns-over-tls
cargo build --release --no-default-features \
    --features dns-over-https,dns-over-tls
```

With a feature disabled, an explicitly configured `https://` or `tls://`
nameserver is rejected during configuration validation with an error naming
the required feature.

## Usage

```bash
sudo mkdir /etc/mudz
sudo cp -fv mudz.config.example.yml /etc/mudz/mudz.config.yml
cargo build --release
sudo systemctl stop mudz.service
sudo cp -fv target/release/mudzd /usr/bin/
sudo cp -fv mudz.service /etc/systemd/system/
sudo systemctl enable mudz.service --now
```

## Embedding

The `mudz` library crate contains the cache server itself, so another daemon
can run it without the `mudzd` binary. Build a `MudzConfig` in code (or load
it with `MudzConfig::from_file()`) and hand it to `MudzServer`:

```rust,no_run
use mudz::{MudzConfig, MudzServer};

# async fn run() -> Result<(), mudz::MudzError> {
let config = MudzConfig::from_file("/etc/mudz/mudz.config.yml")?;
let server = MudzServer::new(config).await?; // validates, binds, bootstraps
server.run().await // blocks until SIGINT/SIGTERM
# }
```

`MudzServer::new()` fails if the configuration is invalid or the UDP socket
cannot be bound. `run()` blocks until the process gets `SIGINT`/`SIGTERM`;
embedders that own their shutdown path call
`run_with_shutdown(shutdown_future)` instead. Both take the server by value
and release the listening sockets before returning, so a configuration
change is handled by dropping the old server and creating a new one. Live
reconfiguration is not supported.

The server only observes its own sockets, so host events it cannot see,
such as the default gateway being replaced by a DHCP lease or a route
apply, are reported through a `MudzNotifier` handle:

```rust,no_run
# async fn run() -> Result<(), mudz::MudzError> {
# let config = mudz::MudzConfig::from_file("/etc/mudz/mudz.config.yml")?;
let server = mudz::MudzServer::new(config).await?;
// Hand this handle to whatever owns the host network state.
let notifier = server.notifier();
tokio::spawn(async move { server.run().await });

// When a DHCP lease or a route apply replaced the default gateway:
notifier.notify_network_change()?;
# Ok(())
# }
```

The notification keeps the DNS cache but clears the upstream failure
state and drops the pooled upstream transports, so resolver groups which
were marked dead are retried by the next query instead of serving
SERVFAIL until their retry backoff elapsed.

## Configuration

Configuration is YAML parsed with the `rmsd_yaml` crate. TOML configuration
files are not supported. The daemon reads `/etc/mudz/mudz.config.yml` by
default.

```yaml
main:
  # Which UDP socket to listen on
  udp_bind: "127.0.0.1:53"
  # Which TCP socket to listen on (optional; defaults to udp_bind). DNS over
  # TCP is required by RFC 7766: clients retry over TCP when a UDP reply is
  # truncated (TC bit), e.g. bind-utils `host` with answers over 512 bytes.
  tcp_bind: "127.0.0.1:53"
  # Maximum number of cache entries. 0 disables caching, queries are still
  # forwarded to the upstream nameservers.
  max_cache_size: 4096
  # Answer A/AAAA queries from /etc/hosts before forwarding them.
  load_etc_hosts: true
  # Log level (trace, debug, info, warn, error)
  log_level: "info"

fallback:
  # Send out DNS request to all nameservers simultaneously, and reply to user
  # once got any valid reply
  nameservers:
    - "https://dns.alidns.com/dns-query"
    - "https://doh.pub/dns-query"
  disable_ipv6: true

# To resolve DoH/DoT hostnames via plain UDP, use the doh section.
# Mandatory if any nameserver is a DoH URL or tls://hostname.
doh:
  nameservers:
    - "223.5.5.5"
    - "119.29.29.29"
  disable_ipv6: false

# Redirect user's request on these domains to specified nameservers instead of
# fallback ones. If none of a group's nameservers can answer (unreachable,
# timing out, or replying SERVFAIL), the request is retried through the
# fallback nameservers.
group:
  google:
    nameservers:
      - "8.8.8.8"
      - "https://dns.google/dns-query"
    domains:
      - "google.com"
      - "youtube.com"

  company:
    nameservers:
      - "10.0.0.1"
    domains:
      - "fish-touching.net"
    # Don't send AAAA queries to this nameserver
    disable_ipv6: true

  # Return NXDOMAIN for these domains without sending any upstream query
  # (useful for blocking domains)
  blocked:
    nameservers: []
    domains:
      - "ads.example.com"
```

## License

Apache License Version 2.0
http://www.apache.org/licenses/
