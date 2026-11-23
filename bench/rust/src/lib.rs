//! rustls benchmark shim: a C ABI over rustls 0.23 + aws-lc-rs for the clever-tls13
//! comparison benchmarks. See rustls_shim.h for the API contract.
//!
//! Single-threaded use only: all state lives in one process-global slot.

use std::cell::UnsafeCell;
use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ConnectionCommon, ServerConfig, ServerConnection};

mod common;

// Error codes (all nonzero). Kept in sync with rustls_shim.h.
const E_ARG: i32 = 1; // bad argument (null pointer, unknown group)
const E_CLIENT_CONFIG: i32 = 2; // building the client config failed
const E_SERVER_CONFIG: i32 = 3; // building the server config failed
const E_NOT_SETUP: i32 = 4; // rls_setup / rls_records_setup not called
const E_TLS: i32 = 5; // rustls reported an error
const E_STUCK: i32 = 6; // no progress while still handshaking / plaintext short

struct Shim {
    client_cfg: Arc<ClientConfig>,
    server_cfg: Arc<ServerConfig>,
    server_name: ServerName<'static>,
    /// Transfer buffer, reused across calls (only grows).
    buf: Vec<u8>,
    /// Connected pair for rls_records.
    pair: Option<(ClientConnection, ServerConnection)>,
}

struct Global(UnsafeCell<Option<Shim>>);
// SAFETY: the C API is documented as single-threaded.
unsafe impl Sync for Global {}
static STATE: Global = Global(UnsafeCell::new(None));

#[inline]
fn state() -> &'static mut Option<Shim> {
    // SAFETY: single-threaded use (see rustls_shim.h); no reference outlives a call.
    unsafe { &mut *STATE.0.get() }
}

unsafe fn bytes<'a>(p: *const u8, len: usize) -> Option<&'a [u8]> {
    if p.is_null() || len == 0 {
        None
    } else {
        Some(std::slice::from_raw_parts(p, len))
    }
}

/// Moves everything `from` wants to send into `to`, processing it there.
/// Returns the number of bytes moved.
#[inline]
fn xfer<A, B>(
    from: &mut ConnectionCommon<A>,
    to: &mut ConnectionCommon<B>,
    buf: &mut Vec<u8>,
) -> Result<usize, i32> {
    buf.clear();
    while from.wants_write() {
        from.write_tls(buf).map_err(|_| E_TLS)?;
    }
    let n = buf.len();
    let mut rd: &[u8] = buf;
    while !rd.is_empty() {
        to.read_tls(&mut rd).map_err(|_| E_TLS)?;
        to.process_new_packets().map_err(|_| E_TLS)?;
    }
    Ok(n)
}

/// One full in-memory handshake between fresh client and server connections.
#[inline]
fn handshake(s: &mut Shim) -> Result<(ClientConnection, ServerConnection), i32> {
    let mut c = ClientConnection::new(s.client_cfg.clone(), s.server_name.clone())
        .map_err(|_| E_TLS)?;
    let mut v = ServerConnection::new(s.server_cfg.clone()).map_err(|_| E_TLS)?;
    loop {
        let a = xfer(&mut *c, &mut *v, &mut s.buf)?;
        let b = xfer(&mut *v, &mut *c, &mut s.buf)?;
        if a == 0 && b == 0 {
            if c.is_handshaking() || v.is_handshaking() {
                return Err(E_STUCK);
            }
            return Ok((c, v));
        }
    }
}

/// Builds and stores the client and server configs. group: 0 = X25519, 1 = X25519MLKEM768.
#[no_mangle]
pub unsafe extern "C" fn rls_setup(
    group: i32,
    cert_der: *const u8,
    cert_len: usize,
    key_der: *const u8,
    key_len: usize,
    ca_der: *const u8,
    ca_len: usize,
) -> i32 {
    let Some(g) = common::group_by_id(group) else { return E_ARG };
    let (Some(cert), Some(key), Some(ca)) =
        (bytes(cert_der, cert_len), bytes(key_der, key_len), bytes(ca_der, ca_len))
    else {
        return E_ARG;
    };
    let client_cfg = match common::client_config(&[g], ca) {
        Ok(c) => Arc::new(c),
        Err(_) => return E_CLIENT_CONFIG,
    };
    let server_cfg = match common::server_config(&[g], cert, key) {
        Ok(c) => Arc::new(c),
        Err(_) => return E_SERVER_CONFIG,
    };
    let server_name = match ServerName::try_from("localhost") {
        Ok(n) => n,
        Err(_) => return E_ARG,
    };
    *state() = Some(Shim {
        client_cfg,
        server_cfg,
        server_name,
        buf: Vec::with_capacity(64 * 1024),
        pair: None,
    });
    0
}

/// One complete TLS 1.3 handshake in memory (the timed unit of the handshake benchmark).
#[no_mangle]
pub extern "C" fn rls_handshake() -> i32 {
    let Some(s) = state().as_mut() else { return E_NOT_SETUP };
    match handshake(s) {
        Ok(_pair) => 0, // dropped here: part of the per-handshake cost
        Err(e) => e,
    }
}

/// Creates and stores one connected (handshaken) pair for rls_records.
#[no_mangle]
pub extern "C" fn rls_records_setup() -> i32 {
    let Some(s) = state().as_mut() else { return E_NOT_SETUP };
    s.pair = None;
    match handshake(s) {
        Ok((mut c, v)) => {
            // Let writer().write_all() encrypt a whole message (up to 1 MiB and
            // beyond) into the outgoing buffer in one go instead of stopping at
            // the default 64 KiB limit.
            c.set_buffer_limit(None);
            if s.buf.capacity() < (1 << 20) + (1 << 16) {
                s.buf.reserve((1 << 20) + (1 << 16));
            }
            s.pair = Some((c, v));
            0
        }
        Err(e) => e,
    }
}

/// Client seals `len` bytes of application data, the server opens them into `out`.
#[no_mangle]
pub unsafe extern "C" fn rls_records(msg: *const u8, len: usize, out: *mut u8) -> i32 {
    let Some(s) = state().as_mut() else { return E_NOT_SETUP };
    let Some((c, v)) = s.pair.as_mut() else { return E_NOT_SETUP };
    if len == 0 {
        return 0;
    }
    if msg.is_null() || out.is_null() {
        return E_ARG;
    }
    let msg = std::slice::from_raw_parts(msg, len);
    let out = std::slice::from_raw_parts_mut(out, len);

    // Seal: all records into the client's outgoing buffer, then onto the "wire".
    if c.writer().write_all(msg).is_err() {
        return E_TLS;
    }
    let buf = &mut s.buf;
    buf.clear();
    while c.wants_write() {
        if c.write_tls(buf).is_err() {
            return E_TLS;
        }
    }

    // Open: feed the wire bytes to the server, draining plaintext as it appears
    // (rustls caps buffered received plaintext at 16 KiB).
    let mut rd: &[u8] = buf;
    let mut pos = 0;
    while pos < len {
        if !rd.is_empty() {
            if v.read_tls(&mut rd).is_err() || v.process_new_packets().is_err() {
                return E_TLS;
            }
        }
        match v.reader().read(&mut out[pos..]) {
            Ok(0) => return E_STUCK, // close_notify / EOF: cannot happen here
            Ok(n) => pos += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if rd.is_empty() {
                    return E_STUCK;
                }
            }
            Err(_) => return E_TLS,
        }
    }
    if !rd.is_empty() {
        return E_STUCK; // more wire bytes than plaintext asked for
    }
    #[cfg(debug_assertions)]
    {
        if out != msg {
            return E_STUCK;
        }
    }
    0
}

/// Frees everything rls_setup / rls_records_setup stored.
#[no_mangle]
pub extern "C" fn rls_free() {
    *state() = None;
}
