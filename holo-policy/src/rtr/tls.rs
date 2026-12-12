// Copyright (c) The Holo Core Contributors
// SPDX-License-Identifier: MIT

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::{ResolvesClientCert, Resumption};
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, DnsName, PrivateKeyDer};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::{
    ClientConfig, RootCertStore, SignatureScheme, version,
};

#[derive(Clone, Debug)]
pub(crate) struct TlsFiles {
    pub server_name: String,
    pub ca_file: String,
    pub certificate_file: String,
    pub private_key_file: String,
}

#[derive(Debug)]
pub(crate) struct TlsClient {
    pub files: TlsFiles,
    name: DnsName<'static>,
    config: ClientConfig,
}

fn read_certificates(path: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let read =
        || CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>();
    let certs = read().map_err(|e| io::Error::other(format!("{path}: {e}")))?;
    if certs.is_empty() {
        return Err(io::Error::other(format!("{path}: no PEM certificates")));
    }
    Ok(certs)
}

impl TlsFiles {
    pub fn load(&self) -> io::Result<Arc<TlsClient>> {
        let name = DnsName::try_from(self.server_name.clone())
            .map_err(|_| io::Error::other("server-name must be a DNS name"))?;
        let mut roots = RootCertStore::empty();
        for cert in read_certificates(&self.ca_file)? {
            roots.add(cert).map_err(|e| {
                io::Error::other(format!("{}: {e}", self.ca_file))
            })?;
        }
        let certs = read_certificates(&self.certificate_file)?;
        let key = PrivateKeyDer::from_pem_file(&self.private_key_file)
            .map_err(|e| {
                io::Error::other(format!("{}: {e}", self.private_key_file))
            })?;
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_protocol_versions(&[&version::TLS13])
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_client_auth_cert(certs, key)
                .map_err(io::Error::other)?;
        config.resumption = Resumption::disabled();
        Ok(Arc::new(TlsClient {
            files: self.clone(),
            name,
            config,
        }))
    }
}

// rustls also permits a server-authenticated handshake when the peer omits
// CertificateRequest. RTR requires the router to present its certificate.
#[derive(Debug)]
struct ClientIdentity {
    resolver: Arc<dyn ResolvesClientCert>,
    presented: AtomicBool,
}

impl ResolvesClientCert for ClientIdentity {
    fn has_certs(&self) -> bool {
        self.resolver.has_certs()
    }

    fn resolve(
        &self,
        hints: &[&[u8]],
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let cert = self.resolver.resolve(hints, schemes)?;
        cert.key.choose_scheme(schemes)?;
        self.presented.store(true, Ordering::Relaxed);
        Some(cert)
    }
}

impl TlsClient {
    pub async fn connect(
        &self,
        tcp: TcpStream,
    ) -> io::Result<TlsStream<TcpStream>> {
        let mut config = self.config.clone();
        let identity = Arc::new(ClientIdentity {
            resolver: config.client_auth_cert_resolver.clone(),
            presented: AtomicBool::new(false),
        });
        config.client_auth_cert_resolver = identity.clone();
        let stream = TlsConnector::from(Arc::new(config))
            .connect(self.name.clone().into(), tcp)
            .await?;
        if !identity.presented.load(Ordering::Relaxed) {
            return Err(io::Error::other(
                "RTR cache did not negotiate client certificate authentication",
            ));
        }
        Ok(stream)
    }
}
