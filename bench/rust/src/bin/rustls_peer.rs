//! rustls TCP interop peer for clever-tls13 (TLS 1.3, TLS13_CHACHA20_POLY1305_SHA256,
//! one key exchange group, no resumption, no client auth).
//!
//!   rustls_peer server --port P --cert ed25519.der --key ed25519.key.der
//!                      (--group x25519|x25519mlkem768 | --groups x25519,x25519mlkem768)
//!       Listens on 127.0.0.1:P, accepts ONE connection, completes the handshake, echoes
//!       every application data message back until the client sends close_notify (or
//!       closes), then sends close_notify and exits 0. Prints the negotiated group and
//!       cipher suite to stderr.
//!
//!   rustls_peer client --port P --ca ca.der --group x25519|x25519mlkem768 --message STR
//!                      [--key-update] [--rev | --no-echo]
//!       Connects to 127.0.0.1:P (server name "localhost"), sends STR, reads the echo of
//!       STR and prints it to stdout. --key-update: after the first echo, refresh the
//!       traffic keys (KeyUpdate, update_requested), send STR again and read the second
//!       echo. --rev: the server is `openssl s_server -rev` (STR is sent as one
//!       newline-terminated line, the expected echo is the reversed line). --no-echo:
//!       send only, expect no reply. Then sends close_notify and exits 0.
//!
//! Exit status is nonzero on any error, including an echo mismatch.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, CommonState, ServerConnection, StreamOwned};

#[path = "../common.rs"]
mod common;

const IO_TIMEOUT: Duration = Duration::from_secs(30);

type Res<T> = Result<T, String>;

struct Args {
    mode: String,
    port: Option<u16>,
    cert: Option<String>,
    key: Option<String>,
    ca: Option<String>,
    groups: Vec<&'static dyn SupportedKxGroup>,
    message: Option<String>,
    key_update: bool,
    rev: bool,
    no_echo: bool,
}

fn usage() -> String {
    "usage:\n  rustls_peer server --port P --cert CERT.der --key KEY.der \
     (--group x25519|x25519mlkem768 | --groups G1,G2)\n  rustls_peer client --port P \
     --ca CA.der --group x25519|x25519mlkem768 --message STR [--key-update] [--rev | --no-echo]"
        .to_string()
}

fn parse_groups(list: &str) -> Res<Vec<&'static dyn SupportedKxGroup>> {
    list.split(',')
        .map(|g| common::group_by_name(g.trim()).ok_or_else(|| format!("unknown group {g:?}")))
        .collect()
}

fn parse_args() -> Res<Args> {
    let mut it = std::env::args().skip(1);
    let mode = it.next().ok_or_else(usage)?;
    if mode != "server" && mode != "client" {
        return Err(usage());
    }
    let mut a = Args {
        mode,
        port: None,
        cert: None,
        key: None,
        ca: None,
        groups: Vec::new(),
        message: None,
        key_update: false,
        rev: false,
        no_echo: false,
    };
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--port" => a.port = Some(val()?.parse().map_err(|e| format!("--port: {e}"))?),
            "--cert" => a.cert = Some(val()?),
            "--key" => a.key = Some(val()?),
            "--ca" => a.ca = Some(val()?),
            "--group" => {
                let g = parse_groups(&val()?)?;
                if g.len() != 1 {
                    return Err("--group takes exactly one group (use --groups)".into());
                }
                a.groups = g;
            }
            "--groups" => a.groups = parse_groups(&val()?)?,
            "--message" => a.message = Some(val()?),
            "--key-update" => a.key_update = true,
            "--rev" => a.rev = true,
            "--no-echo" => a.no_echo = true,
            _ => return Err(format!("unknown argument {flag:?}\n{}", usage())),
        }
    }
    if a.port.is_none() || a.groups.is_empty() {
        return Err(usage());
    }
    if a.mode == "client" && a.groups.len() != 1 {
        return Err("client takes exactly one --group".into());
    }
    Ok(a)
}

fn read_file(path: &Option<String>, what: &str) -> Res<Vec<u8>> {
    let p = path.as_ref().ok_or_else(|| format!("missing --{what}"))?;
    std::fs::read(p).map_err(|e| format!("reading {p}: {e}"))
}

fn describe(side: &str, st: &CommonState) -> String {
    let group = st
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "?".into());
    let suite = st
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_else(|| "?".into());
    let version = st
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "?".into());
    format!("rustls_peer {side}: version={version} group={group} cipher_suite={suite}")
}

fn server(a: &Args) -> Res<()> {
    let cert = read_file(&a.cert, "cert")?;
    let key = read_file(&a.key, "key")?;
    let cfg = common::server_config(&a.groups, &cert, &key)
        .map_err(|e| format!("server config: {e}"))?;
    let port = a.port.unwrap();
    let listener =
        TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("bind 127.0.0.1:{port}: {e}"))?;
    let (sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
    drop(listener);
    sock.set_read_timeout(Some(IO_TIMEOUT)).map_err(|e| e.to_string())?;
    sock.set_nodelay(true).map_err(|e| e.to_string())?;

    let conn = ServerConnection::new(Arc::new(cfg)).map_err(|e| format!("server: {e}"))?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    eprintln!("{}", describe("server", &tls.conn));

    let mut buf = vec![0u8; 64 * 1024];
    let mut echoed = 0usize;
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break, // close_notify received
            Ok(n) => {
                tls.write_all(&buf[..n]).map_err(|e| format!("echo write: {e}"))?;
                tls.flush().map_err(|e| format!("echo flush: {e}"))?;
                echoed += n;
            }
            // Peer closed the TCP connection without close_notify.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                eprintln!("rustls_peer server: peer closed without close_notify");
                break;
            }
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    tls.conn.send_close_notify();
    // The peer may already have closed its end; a failure to deliver our
    // close_notify then is not an error of the exchange.
    if let Err(e) = tls.flush() {
        eprintln!("rustls_peer server: sending close_notify: {e} (ignored)");
    }
    eprintln!("rustls_peer server: echoed {echoed} bytes, closed");
    Ok(())
}

fn exchange(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    send: &[u8],
    expect_len: usize,
) -> Res<Vec<u8>> {
    tls.write_all(send).map_err(|e| format!("write: {e}"))?;
    tls.flush().map_err(|e| format!("flush: {e}"))?;
    let mut got = vec![0u8; expect_len];
    tls.read_exact(&mut got).map_err(|e| format!("reading echo: {e}"))?;
    Ok(got)
}

fn client(a: &Args) -> Res<()> {
    let ca = read_file(&a.ca, "ca")?;
    let msg = a.message.clone().ok_or("missing --message")?;
    if msg.is_empty() {
        return Err("--message must not be empty".into());
    }
    let cfg = common::client_config(&a.groups, &ca).map_err(|e| format!("client config: {e}"))?;
    let port = a.port.unwrap();
    let sock = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("connect 127.0.0.1:{port}: {e}"))?;
    sock.set_read_timeout(Some(IO_TIMEOUT)).map_err(|e| e.to_string())?;
    sock.set_nodelay(true).map_err(|e| e.to_string())?;
    let name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| format!("client: {e}"))?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    eprintln!("{}", describe("client", &tls.conn));

    // What goes on the wire and what must come back.
    let (wire, expected): (Vec<u8>, Vec<u8>) = if a.rev {
        // openssl s_server -rev: line-based, strips CR/LF, reverses, appends "\n".
        let line = msg.trim_end_matches(['\r', '\n']);
        if line.contains('\n') {
            return Err("--rev takes a single-line --message".into());
        }
        let mut rev: Vec<u8> = line.as_bytes().iter().rev().copied().collect();
        rev.push(b'\n');
        (format!("{line}\n").into_bytes(), rev)
    } else {
        (msg.clone().into_bytes(), msg.clone().into_bytes())
    };

    let rounds = if a.key_update { 2 } else { 1 };
    for round in 0..rounds {
        if round == 1 {
            tls.conn
                .refresh_traffic_keys()
                .map_err(|e| format!("refresh_traffic_keys: {e}"))?;
        }
        if a.no_echo {
            tls.write_all(&wire).map_err(|e| format!("write: {e}"))?;
            tls.flush().map_err(|e| format!("flush: {e}"))?;
            println!("sent {} bytes (no echo expected)", wire.len());
            continue;
        }
        let got = exchange(&mut tls, &wire, expected.len())?;
        if got != expected {
            return Err(format!(
                "echo mismatch in round {}: expected {:?}, got {:?}",
                round + 1,
                String::from_utf8_lossy(&expected),
                String::from_utf8_lossy(&got)
            ));
        }
        let text = String::from_utf8_lossy(&got);
        println!("{}", text.strip_suffix('\n').unwrap_or(&text));
    }
    if a.key_update {
        eprintln!("rustls_peer client: key update done, second echo verified");
    }

    tls.conn.send_close_notify();
    tls.flush().map_err(|e| format!("sending close_notify: {e}"))?;
    // Best effort: wait for the server's close_notify (or EOF) so the server can
    // deliver its close_notify before we tear the socket down.
    let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(5)));
    let mut sink = [0u8; 4096];
    loop {
        match tls.read(&mut sink) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let res = parse_args().and_then(|a| if a.mode == "server" { server(&a) } else { client(&a) });
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rustls_peer: error: {e}");
            ExitCode::FAILURE
        }
    }
}
