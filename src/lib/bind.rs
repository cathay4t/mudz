// SPDX-License-Identifier: Apache-2.0

//! Binding upstream sockets to the interface pinned by `%interface`.

use std::net::SocketAddr;

use tokio::net::{TcpSocket, UdpSocket};

use crate::{ErrorKind, MudzError};

/// Add the interface index to an IPv6 address so a link-local destination is
/// reachable even before the socket's device binding is applied.
pub(crate) fn scoped_addr(
    addr: SocketAddr,
    interface: Option<&str>,
) -> Result<SocketAddr, MudzError> {
    let Some(interface) = interface else {
        return Ok(addr);
    };

    #[cfg(unix)]
    if let SocketAddr::V6(mut v6) = addr {
        v6.set_scope_id(interface_index(interface)?);
        return Ok(SocketAddr::V6(v6));
    }

    #[cfg(not(unix))]
    let _ = interface;

    Ok(addr)
}

/// Bind a UDP socket to `interface` before it is connected.
pub(crate) fn bind_udp_device(
    socket: &UdpSocket,
    interface: Option<&str>,
) -> Result<(), MudzError> {
    let Some(interface) = interface else {
        return Ok(());
    };

    #[cfg(any(
        target_os = "android",
        target_os = "fuchsia",
        target_os = "linux"
    ))]
    {
        socket
            .bind_device(Some(interface.as_bytes()))
            .map_err(|e| bind_error("UDP", interface, &e))
    }

    #[cfg(not(any(
        target_os = "android",
        target_os = "fuchsia",
        target_os = "linux"
    )))]
    Err(unsupported(interface))
}

/// Bind a TCP socket to `interface` before it is connected.
pub(crate) fn bind_tcp_device(
    socket: &TcpSocket,
    interface: Option<&str>,
) -> Result<(), MudzError> {
    let Some(interface) = interface else {
        return Ok(());
    };

    #[cfg(any(
        target_os = "android",
        target_os = "fuchsia",
        target_os = "linux"
    ))]
    {
        socket
            .bind_device(Some(interface.as_bytes()))
            .map_err(|e| bind_error("TCP", interface, &e))
    }

    #[cfg(not(any(
        target_os = "android",
        target_os = "fuchsia",
        target_os = "linux"
    )))]
    Err(unsupported(interface))
}

#[cfg(unix)]
fn interface_index(interface: &str) -> Result<u32, MudzError> {
    let name = std::ffi::CString::new(interface).map_err(|_| {
        MudzError::new(
            ErrorKind::InvalidConfig,
            format!("Invalid interface name '{interface}'"),
        )
    })?;
    // SAFETY: `name` is a valid NUL-terminated string.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(MudzError::new(
            ErrorKind::Bug,
            format!(
                "Failed to resolve network interface '{interface}': {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(index)
}

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
fn bind_error(
    protocol: &str,
    interface: &str,
    error: &std::io::Error,
) -> MudzError {
    MudzError::new(
        ErrorKind::Bug,
        format!(
            "Failed to bind {protocol} socket to interface '{interface}': \
             {error}"
        ),
    )
}

#[cfg(not(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux"
)))]
fn unsupported(interface: &str) -> MudzError {
    MudzError::new(
        ErrorKind::InvalidConfig,
        format!(
            "Binding an upstream socket to interface '{interface}' is not \
             supported on this platform"
        ),
    )
}
