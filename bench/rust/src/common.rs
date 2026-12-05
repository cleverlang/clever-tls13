// Shared rustls configuration for the benchmark shim (src/lib.rs) and the interop
// peer (src/bin/rustls_peer.rs): TLS 1.3 only, one suite (TLS13_CHACHA20_POLY1305_SHA256, or
// TLS13_AES_128_GCM_SHA256 when BENCH_SUITE=aes),
// the given key exchange group(s) only, aws-lc-rs crypto, no resumption, no client auth.

use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

/// The group selected by the C API's `group` argument / the peer's `--group` name.
pub fn group_by_id(id: i32) -> Option<&'static dyn SupportedKxGroup> {
    match id {
        0 => Some(aws_lc_rs::kx_group::X25519),
        1 => Some(aws_lc_rs::kx_group::X25519MLKEM768),
        _ => None,
    }
}

#[allow(dead_code)]
pub fn group_by_name(name: &str) -> Option<&'static dyn SupportedKxGroup> {
    match name.to_ascii_lowercase().as_str() {
        "x25519" => group_by_id(0),
        "x25519mlkem768" => group_by_id(1),
        _ => None,
    }
}

fn provider(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![if std::env::var("BENCH_SUITE").map_or(false, |v| v.eq_ignore_ascii_case("aes")) {
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        } else {
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256
        }],
        kx_groups: groups.to_vec(),
        ..aws_lc_rs::default_provider()
    })
}

/// Client: trusts exactly `ca_der` (normal webpki verification), resumption disabled.
pub fn client_config(
    groups: &[&'static dyn SupportedKxGroup],
    ca_der: &[u8],
) -> Result<ClientConfig, rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec()))?;
    let mut cfg = ClientConfig::builder_with_provider(provider(groups))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(cfg)
}

/// Server: one certificate (the leaf, DER) with its PKCS#8 key (DER), no tickets,
/// no session cache, no client auth.
pub fn server_config(
    groups: &[&'static dyn SupportedKxGroup],
    cert_der: &[u8],
    key_der: &[u8],
) -> Result<ServerConfig, rustls::Error> {
    let certs = vec![CertificateDer::from(cert_der.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
    let mut cfg = ServerConfig::builder_with_provider(provider(groups))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.max_early_data_size = 0;
    Ok(cfg)
}
