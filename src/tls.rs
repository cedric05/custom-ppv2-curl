//! TLS client setup: rustls (ring) + the OS trust store via rustls-platform-verifier.

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::path::Path;
use std::sync::Arc;

pub struct TlsOptions<'a> {
    pub insecure: bool,
    pub cacert: Option<&'a Path>,
    pub alpn_h1: bool,
}

// ring: pure Rust + asm, cross-compiles cleanly to musl. (It lacks post-quantum KX, hence the deprecation.)
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn client_config(opts: &TlsOptions) -> Result<ClientConfig> {
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("configuring TLS protocol versions")?;

    let mut config = if opts.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth()
    } else {
        #[allow(unused_mut)]
        let mut extra: Vec<CertificateDer<'static>> = Vec::new();
        if let Some(p) = opts.cacert {
            for c in CertificateDer::pem_file_iter(p).with_context(|| format!("reading CA file {}", p.display()))? {
                extra.push(c.with_context(|| format!("parsing CA file {}", p.display()))?);
            }
        }
        #[cfg(feature = "bundled-roots")]
        extra.extend(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());

        // OS trust store (Keychain / Windows cert store / system CA files on Linux) + extras.
        let verifier = rustls_platform_verifier::Verifier::new_with_extra_roots(extra, provider)
            .context("initialising platform certificate verifier")?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    };
    if opts.alpn_h1 {
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    Ok(config)
}

pub fn server_name(host: &str, sni: Option<&str>) -> Result<ServerName<'static>> {
    let name = sni.unwrap_or(host).to_string();
    ServerName::try_from(name.clone()).with_context(|| format!("invalid TLS server name '{name}'"))
}

/// `-k/--insecure`: accept any certificate.
#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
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
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
