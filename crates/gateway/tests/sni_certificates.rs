//! B01: one TLS port serves a certificate per name (SNI), and certificate
//! changes are served without a restart.
//!
//! The certificates are minted at test time with rcgen and written to files.
//! A [`CertReloader`] reads them as the running process does (configured files
//! and site files), and the real Pingora TLS endpoint and the real QUIC
//! listener both serve its [`CertStore`]. Every check is a real handshake
//! whose presented leaf is compared with the certificate expected:
//!
//! - exact names (any case), a one-label wildcard, the default for an unknown
//!   name and for a client that sends no SNI;
//! - a renewal written over the files is served after a reload, on the same
//!   running listener;
//! - a broken replacement (a key that is not the certificate's) keeps the
//!   previous certificate serving and is reported;
//! - HTTP/3 presents the same certificate for the same name.

mod common;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Fallible, TestResult, free_port, plain_engine, runtime};
use gateway::cert_index::{CertReloader, CertSources, CertStore};
use gateway::proxy::WafProxy;
use gateway::router::HostRouter;
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::server::configuration::ServerConf;
use pingora_core::services::Service as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use waf_common::HostConfig;

/// A certificate minted for this test: its PEM, its key and its DER leaf.
struct Minted {
    cert_pem: String,
    key_pem: String,
    der: Vec<u8>,
}

fn mint(names: &[&str]) -> Fallible<Minted> {
    let key = rcgen::KeyPair::generate()?;
    let params = rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())?;
    let cert = params.self_signed(&key)?;
    Ok(Minted {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        der: cert.der().to_vec(),
    })
}

/// Write `contents` to `path` through a rename, as a deploy tool would.
fn write_atomically(path: &Path, contents: &str) -> Fallible<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// A fresh directory for this test's certificate files.
fn cert_dir(name: &str) -> Fallible<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("sni-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// `(cert path, key path)` under `dir` for `stem`, written from `minted`.
fn files(dir: &Path, stem: &str, minted: &Minted) -> Fallible<(String, String)> {
    let cert = dir.join(format!("{stem}.crt"));
    let key = dir.join(format!("{stem}.key"));
    write_atomically(&cert, &minted.cert_pem)?;
    write_atomically(&key, &minted.key_pem)?;
    Ok((cert.display().to_string(), key.display().to_string()))
}

fn site(code: &str, host: &str, (cert, key): &(String, String)) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: code.to_owned(),
        host: host.to_owned(),
        port: 443,
        ssl: true,
        upstream_ssl: Some(false),
        remote_host: "127.0.0.1".to_owned(),
        remote_port: 9,
        cert_file: Some(cert.clone()),
        key_file: Some(key.clone()),
        ..HostConfig::default()
    })
}

// ─── A client that records what it was shown ────────────────────────────────

/// Accepts any certificate and checks only the handshake signature, so a
/// handshake completes whatever the server presents and the test reads the
/// leaf afterwards.
#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_config(alpn: &[u8]) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config
}

/// The server name a client sends: a DNS name (sent as SNI), or no SNI at all
/// (an IP address is never sent as SNI).
fn server_name(sni: Option<&str>) -> Fallible<ServerName<'static>> {
    Ok(match sni {
        Some(name) => ServerName::try_from(name.to_owned())?,
        None => ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into()),
    })
}

/// The leaf the TLS listener on `port` presents to a client asking for `sni`.
fn tcp_leaf(port: u16, sni: Option<&str>) -> Fallible<Vec<u8>> {
    let mut conn = rustls::ClientConnection::new(Arc::new(client_config(b"http/1.1")), server_name(sni)?)?;
    let mut sock = TcpStream::connect(("127.0.0.1", port))?;
    sock.set_read_timeout(Some(Duration::from_secs(10)))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    let leaf = conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or("the server presented no certificate")?
        .to_vec();
    // A request through the proxy, so the endpoint is the proxy and not a
    // bare TLS acceptor: `/health` is answered without an upstream.
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET /health HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n")?;
    let mut reply = Vec::new();
    let _ = tls.read_to_end(&mut reply);
    if !reply.starts_with(b"HTTP/1.1 200") {
        return Err(format!("unexpected reply: {:?}", String::from_utf8_lossy(&reply)).into());
    }
    Ok(leaf)
}

/// The leaf the QUIC listener at `addr` presents to a client asking for `sni`.
async fn quic_leaf(addr: SocketAddr, sni: &str) -> Fallible<Vec<u8>> {
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(client_config(b"h3"))?;
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let conn = endpoint.connect(addr, sni)?.await?;
    let identity = conn.peer_identity().ok_or("no peer identity")?;
    let chain = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| "the peer identity is not a certificate chain")?;
    let leaf = chain.first().ok_or("an empty chain")?.to_vec();
    conn.close(quinn::VarInt::from_u32(0), b"");
    Ok(leaf)
}

// ─── The TLS endpoint ───────────────────────────────────────────────────────

/// A running Pingora TLS endpoint; stopped when dropped.
struct TlsGateway {
    port: u16,
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl Drop for TlsGateway {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

/// The proxy service over TLS, its certificate chosen per handshake by
/// `store`, as `main.rs` attaches it.
fn start_tls_gateway(router: &Arc<HostRouter>, store: &Arc<CertStore>) -> Fallible<TlsGateway> {
    let rt = runtime()?;
    let engine = plain_engine()?;
    let conf = Arc::new(ServerConf::default());
    for _ in 0..5 {
        let port = free_port()?;
        let mut service =
            pingora_proxy::http_proxy_service(&conf, WafProxy::new(Arc::clone(router), Arc::clone(&engine)));
        let mut settings = TlsSettings::intermediate("", "")?;
        settings.set_cert_resolver(Arc::clone(store) as Arc<dyn rustls::server::ResolvesServerCert>);
        settings.enable_h2();
        service.add_tls_with_settings(&format!("127.0.0.1:{port}"), None, settings);
        let (shutdown, watch) = tokio::sync::watch::channel(false);
        let task = rt.spawn(async move { service.start_service(None, watch, 1).await });
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !task.is_finished() {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Ok(TlsGateway { port, shutdown });
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        task.abort();
    }
    Err("the TLS gateway never came up".into())
}

// ─── The test ───────────────────────────────────────────────────────────────

#[test]
fn one_port_serves_a_certificate_per_name_and_swaps_without_a_restart() -> TestResult {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = cert_dir("swap")?;

    let default = mint(&["default.example"])?;
    let shop = mint(&["a.example"])?;
    let wild = mint(&["*.wild.example"])?;
    let default_files = files(&dir, "default", &default)?;
    let shop_files = files(&dir, "shop", &shop)?;
    let wild_files = files(&dir, "wild", &wild)?;

    let router = Arc::new(HostRouter::new());
    router.register(&site("s-shop", "a.example", &shop_files));
    router.register(&site("s-wild", "api.wild.example", &wild_files));
    let reloader = CertReloader::new(
        CertStore::new(),
        CertSources {
            proxy_files: (Some(default_files.0), Some(default_files.1)),
            http3_files: (None, None),
            router: Some(Arc::clone(&router)),
            db: None,
        },
        30,
    );
    let report = runtime()?.block_on(reloader.reload_now());
    assert!(report.changed && report.rejected.is_empty(), "{report:?}");
    assert_eq!(report.served, 3, "{report:?}");

    let gateway = start_tls_gateway(&router, reloader.store())?;
    let port = gateway.port;

    // Exact names, in any case; a one-label wildcard; the default.
    assert_eq!(tcp_leaf(port, Some("a.example"))?, shop.der, "exact name");
    assert_eq!(tcp_leaf(port, Some("A.Example"))?, shop.der, "SNI is case-insensitive");
    assert_eq!(tcp_leaf(port, Some("api.wild.example"))?, wild.der, "bound site name");
    assert_eq!(tcp_leaf(port, Some("other.wild.example"))?, wild.der, "wildcard");
    assert_eq!(
        tcp_leaf(port, Some("x.other.wild.example"))?,
        default.der,
        "a wildcard covers one label"
    );
    assert_eq!(tcp_leaf(port, Some("unknown.example"))?, default.der, "unknown name");
    assert_eq!(tcp_leaf(port, None)?, default.der, "no SNI");

    // A renewal written over the site's files: served after a reload, same listener.
    let renewed = mint(&["a.example"])?;
    files(&dir, "shop", &renewed)?;
    let report = runtime()?.block_on(reloader.reload_now());
    assert!(report.changed, "{report:?}");
    assert_eq!(
        tcp_leaf(port, Some("a.example"))?,
        renewed.der,
        "renewal swapped in live"
    );
    assert_eq!(tcp_leaf(port, None)?, default.der, "the other names are untouched");

    // A broken replacement: the key no longer belongs to the certificate.
    let stranger = mint(&["a.example"])?;
    write_atomically(&dir.join("shop.key"), &stranger.key_pem)?;
    let report = runtime()?.block_on(reloader.reload_now());
    assert!(!report.changed, "{report:?}");
    assert!(
        report.failed("site:s-shop").is_some_and(|r| r.contains("not a pair")),
        "{report:?}"
    );
    assert_eq!(
        tcp_leaf(port, Some("a.example"))?,
        renewed.der,
        "the previous certificate keeps serving"
    );

    // An unreadable file is the same: the previous certificate keeps serving.
    std::fs::remove_file(dir.join("shop.crt"))?;
    let report = runtime()?.block_on(reloader.reload_now());
    assert_eq!(report.kept_previous.len(), 1, "{report:?}");
    assert_eq!(tcp_leaf(port, Some("a.example"))?, renewed.der);

    // HTTP/3 serves the same index: the same certificate for the same name.
    let quic = runtime()?.block_on(async {
        let engine = plain_engine()?;
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let addr = socket.local_addr()?;
        drop(socket);
        let resolver: Arc<dyn rustls::server::ResolvesServerCert> = reloader.store().clone();
        let server = tokio::spawn(gateway::http3::start_http3_server(
            addr,
            resolver,
            gateway::http3::Http3Service::new(engine, Arc::clone(&router)),
        ));
        let mut leaves = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut last = String::new();
        while leaves.is_empty() && Instant::now() < deadline {
            match quic_leaf(addr, "a.example").await {
                Ok(leaf) => leaves.push(leaf),
                Err(e) => {
                    last = e.to_string();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        if leaves.is_empty() {
            server.abort();
            return Err(format!("no QUIC handshake: {last}").into());
        }
        leaves.push(quic_leaf(addr, "other.wild.example").await?);
        leaves.push(quic_leaf(addr, "unknown.example").await?);
        server.abort();
        Fallible::Ok(leaves)
    })?;
    assert_eq!(
        quic,
        vec![renewed.der, wild.der, default.der],
        "HTTP/3 picks as TCP does"
    );

    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
