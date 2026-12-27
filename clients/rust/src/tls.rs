//! Encrypted connections (`https://`), built only with the `tls` feature.
//!
//! The server's certificate is always checked: it must chain to a trusted root and carry
//! the name (or IP address) of the host in the base URL, and it must be within its
//! validity dates. Nothing in this crate turns any of that off; the only setting is
//! [`crate::client::Client::with_root_certificate_file`], which adds roots (an operator's own
//! certificate authority) beside the system's and removes no check.
//!
//! The trusted roots are the system's, read once per process by `rustls-native-certs`: on
//! Linux the files OpenSSL would read, or, when `SSL_CERT_FILE` or `SSL_CERT_DIR` is set,
//! the certificates there instead (as Go's and Python's clients read them). Those variables
//! choose which roots are trusted; they turn no check off. The cryptography is `ring`'s, as
//! rustls' `ring` provider offers it: TLS 1.3 and 1.2, key exchange by X25519, P-256 or
//! P-384.
//!
//! The handshake runs, against the call's one deadline, before any byte of the request is
//! written, so a refused certificate or a handshake that does not end in time is a call that
//! sent nothing: the token and the code never leave this process.

use std::io::{self, Read};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::client::Deadline;

/// The system's roots, read once: reading them parses a file of a few hundred kilobytes.
fn system_roots() -> &'static [CertificateDer<'static>] {
    static ROOTS: OnceLock<Vec<CertificateDer<'static>>> = OnceLock::new();
    // Load errors (an unreadable file among several) leave the roots that did load; with
    // none at all every handshake is refused for an unknown issuer, never accepted.
    ROOTS.get_or_init(|| rustls_native_certs::load_native_certs().certs)
}

/// What a client of an `https://` daemon keeps: the name its certificate must carry, the
/// roots an operator added, and the configuration built from both and the system's roots.
#[derive(Clone)]
pub(crate) struct Tls {
    name: ServerName<'static>,
    added: Vec<CertificateDer<'static>>,
    config: Arc<ClientConfig>,
}

impl Tls {
    /// For a daemon reached as `host`: a DNS name or an IP address (without brackets).
    pub(crate) fn new(host: &str) -> Result<Tls, String> {
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| format!("{host:?} is not a DNS name or an IP address"))?;
        Tls::with_roots(name, Vec::new())
    }

    fn with_roots(name: ServerName<'static>, added: Vec<CertificateDer<'static>>) -> Result<Tls, String> {
        let mut roots = RootCertStore::empty();
        // A system root this version of webpki cannot use as a trust anchor is skipped, as
        // rustls' own examples skip it; it widens nothing.
        let _ = roots.add_parsable_certificates(system_roots().iter().cloned());
        for cert in &added {
            roots.add(cert.clone()).map_err(|e| format!("a root certificate that cannot be a trust anchor: {e}"))?;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // This client speaks HTTP/1.1 only; a daemon that cannot is refused in the handshake.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Tls { name, added, config: Arc::new(config) })
    }

    /// The same, with every certificate in the PEM file at `path` trusted as a root besides.
    pub(crate) fn add_roots(&self, path: &Path) -> Result<Tls, String> {
        let what = path.display();
        let mut added = self.added.clone();
        let before = added.len();
        for cert in CertificateDer::pem_file_iter(path).map_err(|e| format!("{what}: {e}"))? {
            added.push(cert.map_err(|e| format!("{what}: {e}"))?);
        }
        if added.len() == before {
            return Err(format!("{what} holds no PEM certificate"));
        }
        Tls::with_roots(self.name.clone(), added)
    }

    /// The handshake over `sock`, complete, before anything else is written. An error here
    /// means no byte of the request was written.
    pub(crate) fn handshake(&self, mut sock: Deadline) -> io::Result<StreamOwned<ClientConnection, Deadline>> {
        let mut conn = ClientConnection::new(Arc::clone(&self.config), self.name.clone()).map_err(io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut sock)?;
        }
        Ok(StreamOwned::new(conn, sock))
    }
}

/// A TLS connection whose last write failed. rustls' own stream sends what it still holds
/// before each read, which fails again; this only reads, so an answer that arrived before
/// the other side closed is not lost.
pub(crate) struct ReadOnly(pub(crate) Box<StreamOwned<ClientConnection, Deadline>>);

impl Read for ReadOnly {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let s = &mut *self.0;
        loop {
            match s.conn.reader().read(buf) {
                // Nothing decrypted yet: the next records, or the end, which the reader then says.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    s.conn.read_tls(&mut s.sock)?;
                    s.conn.process_new_packets().map_err(io::Error::other)?;
                }
                done => return done,
            }
        }
    }
}
