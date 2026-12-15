use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use x509_parser::oid_registry::Oid;
use x509_parser::prelude::parse_x509_certificate;
use x509_parser::public_key::PublicKey;

#[derive(Debug, Clone)]
pub struct CertInspection {
    pub subject: String,
    pub issuer: String,
    pub public_key_algorithm: String,
    pub signature_algorithm: String,
    pub key_category: CertKeyCategory,
    pub not_after: Option<DateTime<Utc>>,
    pub is_expired: bool,
    pub chain_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertKeyCategory {
    PqcReady,
    EcdsaP256,
    EcdsaP384OrHigher,
    RsaWeak,
    Rsa2048,
    Rsa3072OrHigher,
    Ed25519,
    Unknown,
}

/// Passive verifier used strictly to capture the peer's public X.509 certificate chain
/// for cryptographic auditing (including expired or self-signed certificates).
#[derive(Debug)]
struct CertCaptureVerifier {
    captured: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ServerCertVerifier for CertCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut guard) = self.captured.lock() {
            guard.clear();
            guard.push(end_entity.as_ref().to_vec());
            for cert in intermediates {
                guard.push(cert.as_ref().to_vec());
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// Connect via `tokio-rustls` to retrieve and parse the remote leaf X.509 certificate.
pub async fn inspect_certificate(
    host: &str,
    port: u16,
    op_timeout: Duration,
) -> Result<CertInspection> {
    let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let verifier = Arc::new(CertCaptureVerifier {
        captured: Arc::clone(&captured),
    });

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure rustls protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid TLS server name '{host}'"))?;

    let stream = timeout(op_timeout, TcpStream::connect((host, port)))
        .await
        .context("TCP connect timed out during X.509 inspection")?
        .with_context(|| format!("TCP connect failed to {host}:{port}"))?;

    // Complete handshake; even if server disconnects right after cert flight, check captured certs.
    let _ = timeout(op_timeout, connector.connect(server_name, stream)).await;

    let certs = captured
        .lock()
        .map_err(|_| anyhow!("certificate capture lock poisoned"))?
        .clone();

    let leaf_der = certs
        .first()
        .ok_or_else(|| anyhow!("no X.509 certificate received from {host}:{port}"))?;

    parse_leaf_certificate(leaf_der, certs.len())
}

pub fn parse_leaf_certificate(der: &[u8], chain_len: usize) -> Result<CertInspection> {
    let (_, cert) = parse_x509_certificate(der)
        .map_err(|err| anyhow!("failed to parse X.509 DER certificate: {err}"))?;

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let signature_algorithm = describe_signature_oid(&sig_oid);

    let spki = cert.public_key();
    let pk_oid = spki.algorithm.algorithm.to_id_string();
    let (public_key_algorithm, key_category) = classify_public_key(&pk_oid, spki);

    let not_after_ts = cert.validity().not_after.timestamp();
    let not_after = DateTime::from_timestamp(not_after_ts, 0);
    let is_expired = not_after.map(|expiry| expiry < Utc::now()).unwrap_or(false);

    Ok(CertInspection {
        subject,
        issuer,
        public_key_algorithm,
        signature_algorithm,
        key_category,
        not_after,
        is_expired,
        chain_len,
    })
}

fn classify_public_key(
    pk_oid: &str,
    spki: &x509_parser::x509::SubjectPublicKeyInfo<'_>,
) -> (String, CertKeyCategory) {
    // NIST PQC signature OIDs (ML-DSA-44/65/87, SLH-DSA)
    if matches!(
        pk_oid,
        "2.16.840.1.101.3.4.3.17"
            | "2.16.840.1.101.3.4.3.18"
            | "2.16.840.1.101.3.4.3.19"
            | "2.16.840.1.101.3.4.3.20"
            | "2.16.840.1.101.3.4.3.21"
    ) {
        return (
            format!("ML-DSA / PQC ({pk_oid})"),
            CertKeyCategory::PqcReady,
        );
    }

    // Ed25519
    if pk_oid == "1.3.101.112" {
        return ("Ed25519".to_string(), CertKeyCategory::Ed25519);
    }

    // EC public key (1.2.840.10045.2.1): inspect curve OID parameter
    if pk_oid == "1.2.840.10045.2.1" {
        if let Some(params) = &spki.algorithm.parameters
            && let Ok(curve_oid) = params.as_oid()
        {
            return classify_ec_curve(&curve_oid);
        }
        return (
            "ECDSA (unknown curve)".to_string(),
            CertKeyCategory::Unknown,
        );
    }

    // RSA public key
    if let Ok(PublicKey::RSA(rsa)) = spki.parsed() {
        let bits = rsa.key_size();
        let cat = if bits < 2048 {
            CertKeyCategory::RsaWeak
        } else if bits < 3072 {
            CertKeyCategory::Rsa2048
        } else {
            CertKeyCategory::Rsa3072OrHigher
        };
        return (format!("RSA-{bits}"), cat);
    }

    (format!("OID {pk_oid}"), CertKeyCategory::Unknown)
}

fn classify_ec_curve(curve_oid: &Oid<'_>) -> (String, CertKeyCategory) {
    match curve_oid.to_id_string().as_str() {
        "1.2.840.10045.3.1.7" => (
            "ECDSA P-256 (secp256r1)".to_string(),
            CertKeyCategory::EcdsaP256,
        ),
        "1.3.132.0.10" => ("ECDSA secp256k1".to_string(), CertKeyCategory::EcdsaP256),
        "1.3.132.0.34" => (
            "ECDSA P-384 (secp384r1)".to_string(),
            CertKeyCategory::EcdsaP384OrHigher,
        ),
        "1.3.132.0.35" => (
            "ECDSA P-521 (secp521r1)".to_string(),
            CertKeyCategory::EcdsaP384OrHigher,
        ),
        other => (format!("ECDSA (OID {other})"), CertKeyCategory::Unknown),
    }
}

fn describe_signature_oid(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.10" => "RSASSA-PSS".to_string(),
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption (DEPRECATED)".to_string(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".to_string(),
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44".to_string(),
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65".to_string(),
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87".to_string(),
        other => format!("OID {other}"),
    }
}
