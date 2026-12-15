use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::rules::signatures::{
    GROUP_SECP256R1, GROUP_SECP384R1, GROUP_X25519, GROUP_X25519_MLKEM768, is_pqc_hybrid_group,
};

/// RFC 8446 Section 4.1.3 special SHA-256("HelloRetryRequest") random value.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Valid X25519 basepoint (u = 9) accepted by all standards-compliant TLS implementations.
const X25519_BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMode {
    /// Small classical TLS 1.3/1.2 ClientHello (~280 bytes).
    Classical,
    /// Post-quantum hybrid ClientHello offering X25519MLKEM768 (0x11ec, ~1.5 KB).
    HybridPqc,
    /// Classical ClientHello padded with TLS extension 0x0015 to match HybridPqc byte length.
    ClassicalPadded,
}

#[derive(Debug, Error)]
pub enum WireParseError {
    #[error("unexpected end of TLS frame at offset {0}")]
    Truncated(usize),
    #[error("non-TLS response (record content type 0x{0:02x})")]
    NonTlsRecord(u8),
    #[error("TLS record length {0} exceeds safety limit")]
    OversizedRecord(usize),
    #[error("unexpected handshake message type 0x{0:02x}")]
    UnexpectedHandshakeType(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    ServerHello {
        negotiated_version: u16,
        cipher_suite: u16,
        selected_group: Option<u16>,
    },
    HelloRetryRequest {
        negotiated_version: u16,
        cipher_suite: u16,
        requested_group: Option<u16>,
    },
    TlsAlert {
        level: u8,
        description: u8,
    },
    ConnectionReset(String),
    Timeout,
    ConnectError(String),
    ProtocolError(String),
}

#[derive(Debug, Clone)]
pub struct DifferentialProbeReport {
    pub host: String,
    pub port: u16,
    pub classical_bytes: usize,
    pub hybrid_bytes: usize,
    pub padded_bytes: usize,
    pub classical: ProbeOutcome,
    pub hybrid_pqc: ProbeOutcome,
    pub classical_padded: ProbeOutcome,
    pub diagnosis: DifferentialDiagnosis,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DifferentialDiagnosis {
    PqcHybridReady {
        negotiated_group: u16,
        cipher_suite: u16,
        client_hello_bytes: usize,
    },
    MiddleboxBlocked {
        classical_group: Option<u16>,
        payload_bytes: usize,
        hybrid_failure: String,
        padded_failure: String,
    },
    ClassicalOnlyTls13 {
        negotiated_group: Option<u16>,
        cipher_suite: u16,
        hybrid_hrr_requested: Option<u16>,
    },
    LegacyTls12Only {
        cipher_suite: u16,
    },
    HandshakeRejected {
        reason: String,
    },
    Unreachable {
        reason: String,
    },
}

/// Normalize target strings like `example.com`, `example.com:8443`, `https://example.com/path`, or `[::1]:443`.
pub fn parse_target(raw: &str) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("tls://"))
        .unwrap_or(trimmed);

    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .trim();

    if authority.is_empty() {
        bail!("empty TLS target");
    }

    // Handle bracketed IPv6: `[::1]:443` or `[::1]`
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after_bracket)) = rest.split_once(']') else {
            bail!("invalid bracketed IPv6 target '{raw}'");
        };
        let port = if let Some(port_str) = after_bracket.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .with_context(|| format!("invalid port in target '{raw}'"))?
        } else if after_bracket.is_empty() {
            443
        } else {
            bail!("unexpected suffix in IPv6 target '{raw}'");
        };
        return Ok((host.to_string(), port));
    }

    // Handle `host:port` (when single colon; bare IPv6 without brackets has multiple colons).
    if authority.matches(':').count() == 1
        && let Some((host, port_str)) = authority.split_once(':')
    {
        if host.is_empty() {
            bail!("missing hostname in target '{raw}'");
        }
        let port = port_str
            .parse::<u16>()
            .with_context(|| format!("invalid port in target '{raw}'"))?;
        return Ok((host.to_string(), port));
    }

    Ok((authority.to_string(), 443))
}

/// Execute the 3-point differential TLS probe against `host:port`.
pub async fn run_differential_probe(
    host: &str,
    port: u16,
    probe_timeout: Duration,
) -> DifferentialProbeReport {
    let classical_hello = build_client_hello(host, ProbeMode::Classical, None);
    let hybrid_hello = build_client_hello(host, ProbeMode::HybridPqc, None);
    let padded_hello =
        build_client_hello(host, ProbeMode::ClassicalPadded, Some(hybrid_hello.len()));

    let classical_bytes = classical_hello.len();
    let hybrid_bytes = hybrid_hello.len();
    let padded_bytes = padded_hello.len();

    // Run classical baseline first to avoid wasting probes on unreachable endpoints.
    let classical = execute_single_probe(host, port, &classical_hello, probe_timeout).await;

    let (hybrid_pqc, classical_padded) = match &classical {
        ProbeOutcome::ConnectError(err) => (
            ProbeOutcome::ConnectError(err.clone()),
            ProbeOutcome::ConnectError(err.clone()),
        ),
        _ => {
            let (h, p) = tokio::join!(
                execute_single_probe(host, port, &hybrid_hello, probe_timeout),
                execute_single_probe(host, port, &padded_hello, probe_timeout),
            );
            (h, p)
        }
    };

    let diagnosis = diagnose(&classical, &hybrid_pqc, &classical_padded, hybrid_bytes);

    DifferentialProbeReport {
        host: host.to_string(),
        port,
        classical_bytes,
        hybrid_bytes,
        padded_bytes,
        classical,
        hybrid_pqc,
        classical_padded,
        diagnosis,
    }
}

async fn execute_single_probe(
    host: &str,
    port: u16,
    client_hello: &[u8],
    probe_timeout: Duration,
) -> ProbeOutcome {
    let connect_result = timeout(probe_timeout, TcpStream::connect((host, port))).await;
    let mut stream = match connect_result {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => return ProbeOutcome::ConnectError(err.to_string()),
        Err(_) => return ProbeOutcome::Timeout,
    };

    match timeout(probe_timeout, stream.write_all(client_hello)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return ProbeOutcome::ConnectionReset(err.to_string()),
        Err(_) => return ProbeOutcome::Timeout,
    }

    match timeout(probe_timeout, read_server_hello_record(&mut stream)).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(err)) => ProbeOutcome::ConnectionReset(err.to_string()),
        Err(_) => ProbeOutcome::Timeout,
    }
}

async fn read_server_hello_record(stream: &mut TcpStream) -> Result<ProbeOutcome> {
    let mut header = [0u8; 5];
    if let Err(err) = stream.read_exact(&mut header).await {
        return Ok(ProbeOutcome::ConnectionReset(err.to_string()));
    }

    let content_type = header[0];
    let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if record_len > 18_432 {
        return Ok(ProbeOutcome::ProtocolError(
            WireParseError::OversizedRecord(record_len).to_string(),
        ));
    }

    if content_type != 0x16 && content_type != 0x15 {
        return Ok(ProbeOutcome::ProtocolError(
            WireParseError::NonTlsRecord(content_type).to_string(),
        ));
    }

    let mut payload = vec![0u8; record_len];
    if let Err(err) = stream.read_exact(&mut payload).await {
        return Ok(ProbeOutcome::ConnectionReset(err.to_string()));
    }

    if content_type == 0x15 {
        if payload.len() >= 2 {
            return Ok(ProbeOutcome::TlsAlert {
                level: payload[0],
                description: payload[1],
            });
        }
        return Ok(ProbeOutcome::ProtocolError(
            "truncated TLS alert".to_string(),
        ));
    }

    // Reassemble fragmented handshake records if ServerHello spans more than one TLS record.
    let mut hs_buf = payload;
    while hs_buf.len() >= 4 {
        let hs_len =
            ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
        if hs_buf.len() >= 4 + hs_len || hs_buf.len() >= 32_768 {
            break;
        }
        let mut next_hdr = [0u8; 5];
        if stream.read_exact(&mut next_hdr).await.is_err() || next_hdr[0] != 0x16 {
            break;
        }
        let next_len = u16::from_be_bytes([next_hdr[3], next_hdr[4]]) as usize;
        if next_len > 18_432 {
            break;
        }
        let mut next_chunk = vec![0u8; next_len];
        if stream.read_exact(&mut next_chunk).await.is_err() {
            break;
        }
        hs_buf.extend_from_slice(&next_chunk);
    }

    match parse_server_hello_handshake(&hs_buf) {
        Ok(outcome) => Ok(outcome),
        Err(err) => Ok(ProbeOutcome::ProtocolError(err.to_string())),
    }
}

/// Build a standards-compliant TLS 1.3/1.2 ClientHello wire frame.
pub fn build_client_hello(sni: &str, mode: ProbeMode, target_record_len: Option<usize>) -> Vec<u8> {
    let mut extensions = Vec::with_capacity(1400);

    // 1. server_name (0x0000) — omitted for literal IP addresses per RFC 6066.
    if sni.parse::<IpAddr>().is_err() && !sni.is_empty() {
        let name_bytes = sni.as_bytes();
        let list_len = 1 + 2 + name_bytes.len();
        push_u16(&mut extensions, 0x0000);
        push_u16(&mut extensions, (2 + list_len) as u16);
        push_u16(&mut extensions, list_len as u16);
        extensions.push(0x00); // host_name
        push_u16(&mut extensions, name_bytes.len() as u16);
        extensions.extend_from_slice(name_bytes);
    }

    // 2. ec_point_formats (0x000b)
    push_u16(&mut extensions, 0x000b);
    push_u16(&mut extensions, 2);
    extensions.push(1);
    extensions.push(0); // uncompressed

    // 3. supported_groups (0x000a)
    let groups: &[u16] = match mode {
        ProbeMode::HybridPqc => &[GROUP_X25519_MLKEM768, GROUP_X25519, GROUP_SECP256R1],
        ProbeMode::Classical | ProbeMode::ClassicalPadded => {
            &[GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]
        }
    };
    push_u16(&mut extensions, 0x000a);
    push_u16(&mut extensions, (2 + groups.len() * 2) as u16);
    push_u16(&mut extensions, (groups.len() * 2) as u16);
    for &g in groups {
        push_u16(&mut extensions, g);
    }

    // 4. signature_algorithms (0x000d)
    let sig_algs: &[u16] = &[
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0807, // ed25519
    ];
    push_u16(&mut extensions, 0x000d);
    push_u16(&mut extensions, (2 + sig_algs.len() * 2) as u16);
    push_u16(&mut extensions, (sig_algs.len() * 2) as u16);
    for &alg in sig_algs {
        push_u16(&mut extensions, alg);
    }

    // 5. supported_versions (0x002b): TLS 1.3 + TLS 1.2
    push_u16(&mut extensions, 0x002b);
    push_u16(&mut extensions, 5);
    extensions.push(4);
    push_u16(&mut extensions, 0x0304); // TLS 1.3
    push_u16(&mut extensions, 0x0303); // TLS 1.2

    // 6. psk_key_exchange_modes (0x002d): psk_dhe_ke (1)
    push_u16(&mut extensions, 0x002d);
    push_u16(&mut extensions, 2);
    extensions.push(1);
    extensions.push(1);

    // 7. key_share (0x0033)
    let mut key_shares = Vec::new();
    if mode == ProbeMode::HybridPqc {
        let hybrid_share = build_x25519_mlkem768_key_share();
        push_u16(&mut key_shares, GROUP_X25519_MLKEM768);
        push_u16(&mut key_shares, hybrid_share.len() as u16);
        key_shares.extend_from_slice(&hybrid_share);
    }
    push_u16(&mut key_shares, GROUP_X25519);
    push_u16(&mut key_shares, X25519_BASEPOINT.len() as u16);
    key_shares.extend_from_slice(&X25519_BASEPOINT);

    push_u16(&mut extensions, 0x0033);
    push_u16(&mut extensions, (2 + key_shares.len()) as u16);
    push_u16(&mut extensions, key_shares.len() as u16);
    extensions.extend_from_slice(&key_shares);

    // Assemble ClientHello body (before optional padding extension).
    let base_body_len = build_client_hello_body(&extensions).len();
    let current_record_len = 5 + 4 + base_body_len;

    // 8. padding (0x0015) for ProbeMode::ClassicalPadded to match HybridPqc size.
    if mode == ProbeMode::ClassicalPadded
        && let Some(target_len) = target_record_len
        && target_len > current_record_len + 4
    {
        let pad_len = target_len - current_record_len - 4;
        push_u16(&mut extensions, 0x0015);
        push_u16(&mut extensions, pad_len as u16);
        extensions.resize(extensions.len() + pad_len, 0x00);
    }

    let body = build_client_hello_body(&extensions);
    let hs_len = body.len();

    let mut record = Vec::with_capacity(5 + 4 + hs_len);
    record.push(0x16); // Handshake
    record.push(0x03);
    record.push(0x01); // Legacy record version TLS 1.0 for max middlebox compatibility
    push_u16(&mut record, (4 + hs_len) as u16);

    record.push(0x01); // ClientHello
    record.push(((hs_len >> 16) & 0xff) as u8);
    record.push(((hs_len >> 8) & 0xff) as u8);
    record.push((hs_len & 0xff) as u8);
    record.extend_from_slice(&body);

    record
}

fn build_client_hello_body(extensions: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(128 + extensions.len());

    // Legacy version TLS 1.2 (0x0303)
    push_u16(&mut body, 0x0303);

    // 32-byte client random (seeded from system clock)
    let random = pseudo_random_32(0xA5A5_5A5A);
    body.extend_from_slice(&random);

    // 32-byte legacy session ID (RFC 8446 middlebox compatibility mode)
    body.push(32);
    let session_id = pseudo_random_32(0x5A5A_A5A5);
    body.extend_from_slice(&session_id);

    // Cipher suites: TLS 1.3 + TLS 1.2 fallback suites to accurately detect TLS 1.2-only hosts
    let ciphers: &[u16] = &[
        0x1302, // TLS_AES_256_GCM_SHA384
        0x1301, // TLS_AES_128_GCM_SHA256
        0x1303, // TLS_CHACHA20_POLY1305_SHA256
        0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    ];
    push_u16(&mut body, (ciphers.len() * 2) as u16);
    for &cs in ciphers {
        push_u16(&mut body, cs);
    }

    // Compression methods: null only
    body.push(1);
    body.push(0);

    // Extensions
    push_u16(&mut body, extensions.len() as u16);
    body.extend_from_slice(extensions);

    body
}

/// Constructs a FIPS 203 modulus-valid X25519MLKEM768 key_share (1216 bytes):
/// - 1152 bytes: 768 12-bit coefficients strictly < q (3329) per FIPS 203 Section 7.2
/// - 32 bytes: public seed `rho`
/// - 32 bytes: X25519 basepoint
pub fn build_x25519_mlkem768_key_share() -> Vec<u8> {
    let mut share = Vec::with_capacity(1216);
    // Each 3-byte triple encodes two 12-bit integers:
    // c0 = 0x01 | ((0x00 & 0x0f) << 8) = 1 < 3329
    // c1 = (0x00 >> 4) | (0x01 << 4)   = 16 < 3329
    for _ in 0..384 {
        share.extend_from_slice(&[0x01, 0x00, 0x01]);
    }
    // 32-byte rho seed
    share.extend_from_slice(&[0x42; 32]);
    // 32-byte X25519 public key
    share.extend_from_slice(&X25519_BASEPOINT);
    debug_assert_eq!(share.len(), 1216);
    share
}

/// Parse a raw TLS Handshake payload containing a ServerHello or HelloRetryRequest.
pub fn parse_server_hello_handshake(data: &[u8]) -> Result<ProbeOutcome, WireParseError> {
    if data.len() < 4 {
        return Err(WireParseError::Truncated(0));
    }
    let hs_type = data[0];
    if hs_type != 0x02 {
        return Err(WireParseError::UnexpectedHandshakeType(hs_type));
    }
    let hs_len = ((data[1] as usize) << 16) | ((data[2] as usize) << 8) | (data[3] as usize);
    let end = 4 + hs_len;
    if data.len() < end {
        return Err(WireParseError::Truncated(data.len()));
    }

    let body = &data[4..end];
    let mut pos = 0usize;

    if body.len() < 2 + 32 + 1 {
        return Err(WireParseError::Truncated(pos));
    }
    let legacy_version = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2;

    let random = &body[pos..pos + 32];
    let is_hrr = random == HELLO_RETRY_REQUEST_RANDOM;
    pos += 32;

    let session_id_len = body[pos] as usize;
    pos += 1;
    if pos + session_id_len + 3 > body.len() {
        return Err(WireParseError::Truncated(pos));
    }
    pos += session_id_len;

    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2;

    // Compression method (1 byte)
    pos += 1;

    let mut negotiated_version = legacy_version;
    let mut selected_group: Option<u16> = None;

    if pos + 2 <= body.len() {
        let ext_total_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total_len).min(body.len());

        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let ext_data = &body[pos..pos + ext_len];
            pos += ext_len;

            match ext_type {
                // supported_versions (RFC 8446 Section 4.2.1): 2-byte selected version
                0x002b if ext_data.len() == 2 => {
                    negotiated_version = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                }
                // key_share (RFC 8446 Section 4.2.8): first 2 bytes are NamedGroup
                0x0033 if ext_data.len() >= 2 => {
                    selected_group = Some(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                }
                _ => {}
            }
        }
    }

    if is_hrr {
        Ok(ProbeOutcome::HelloRetryRequest {
            negotiated_version,
            cipher_suite,
            requested_group: selected_group,
        })
    } else {
        Ok(ProbeOutcome::ServerHello {
            negotiated_version,
            cipher_suite,
            selected_group,
        })
    }
}

/// Cross-reference the 3 differential probes to separate PQC readiness,
/// middlebox/WAF packet-size intolerance, and classical-only configurations.
pub fn diagnose(
    classical: &ProbeOutcome,
    hybrid_pqc: &ProbeOutcome,
    classical_padded: &ProbeOutcome,
    hybrid_bytes: usize,
) -> DifferentialDiagnosis {
    // 1. Direct PQC hybrid negotiation succeeded.
    if let ProbeOutcome::ServerHello {
        negotiated_version: 0x0304,
        cipher_suite,
        selected_group: Some(group),
    } = hybrid_pqc
        && is_pqc_hybrid_group(*group)
    {
        return DifferentialDiagnosis::PqcHybridReady {
            negotiated_group: *group,
            cipher_suite: *cipher_suite,
            client_hello_bytes: hybrid_bytes,
        };
    }

    // 2. If classical baseline itself failed to connect, host is unreachable.
    if let ProbeOutcome::ConnectError(reason) = classical {
        return DifferentialDiagnosis::Unreachable {
            reason: reason.clone(),
        };
    }

    // 3. Classical succeeded, check if BOTH oversized probes (hybrid + padded classical) failed.
    let classical_succeeded = matches!(
        classical,
        ProbeOutcome::ServerHello { .. } | ProbeOutcome::HelloRetryRequest { .. }
    );
    let hybrid_transport_failed = is_transport_or_size_failure(hybrid_pqc);
    let padded_transport_failed = is_transport_or_size_failure(classical_padded);

    if classical_succeeded && hybrid_transport_failed && padded_transport_failed {
        let classical_group = match classical {
            ProbeOutcome::ServerHello { selected_group, .. } => *selected_group,
            ProbeOutcome::HelloRetryRequest {
                requested_group, ..
            } => *requested_group,
            _ => None,
        };
        return DifferentialDiagnosis::MiddleboxBlocked {
            classical_group,
            payload_bytes: hybrid_bytes,
            hybrid_failure: describe_outcome(hybrid_pqc),
            padded_failure: describe_outcome(classical_padded),
        };
    }

    // 4. Hybrid returned ServerHello with classical fallback or HRR.
    match hybrid_pqc {
        ProbeOutcome::ServerHello {
            negotiated_version: 0x0304,
            cipher_suite,
            selected_group,
        } => DifferentialDiagnosis::ClassicalOnlyTls13 {
            negotiated_group: *selected_group,
            cipher_suite: *cipher_suite,
            hybrid_hrr_requested: None,
        },
        ProbeOutcome::HelloRetryRequest {
            negotiated_version: 0x0304,
            cipher_suite,
            requested_group,
        } => {
            if let Some(group) = requested_group
                && is_pqc_hybrid_group(*group)
            {
                return DifferentialDiagnosis::PqcHybridReady {
                    negotiated_group: *group,
                    cipher_suite: *cipher_suite,
                    client_hello_bytes: hybrid_bytes,
                };
            }
            DifferentialDiagnosis::ClassicalOnlyTls13 {
                negotiated_group: *requested_group,
                cipher_suite: *cipher_suite,
                hybrid_hrr_requested: *requested_group,
            }
        }
        ProbeOutcome::ServerHello {
            negotiated_version,
            cipher_suite,
            ..
        } if *negotiated_version <= 0x0303 => DifferentialDiagnosis::LegacyTls12Only {
            cipher_suite: *cipher_suite,
        },
        _ => match classical {
            ProbeOutcome::ServerHello {
                negotiated_version: 0x0304,
                cipher_suite,
                selected_group,
            } => DifferentialDiagnosis::ClassicalOnlyTls13 {
                negotiated_group: *selected_group,
                cipher_suite: *cipher_suite,
                hybrid_hrr_requested: None,
            },
            ProbeOutcome::ServerHello {
                negotiated_version,
                cipher_suite,
                ..
            } if *negotiated_version <= 0x0303 => DifferentialDiagnosis::LegacyTls12Only {
                cipher_suite: *cipher_suite,
            },
            ProbeOutcome::Timeout => DifferentialDiagnosis::Unreachable {
                reason: "TCP/TLS timeout on baseline probe".to_string(),
            },
            other => DifferentialDiagnosis::HandshakeRejected {
                reason: describe_outcome(other),
            },
        },
    }
}

fn is_transport_or_size_failure(outcome: &ProbeOutcome) -> bool {
    matches!(
        outcome,
        ProbeOutcome::Timeout
            | ProbeOutcome::ConnectionReset(_)
            | ProbeOutcome::TlsAlert {
                description: 22 | 47 | 50 | 70 | 80,
                ..
            }
    )
}

pub fn describe_outcome(outcome: &ProbeOutcome) -> String {
    match outcome {
        ProbeOutcome::ServerHello {
            negotiated_version,
            cipher_suite,
            selected_group,
        } => format!(
            "ServerHello(ver=0x{negotiated_version:04x}, suite=0x{cipher_suite:04x}, group={})",
            selected_group
                .map(|g| format!("0x{g:04x}"))
                .unwrap_or_else(|| "none".to_string())
        ),
        ProbeOutcome::HelloRetryRequest {
            negotiated_version,
            cipher_suite,
            requested_group,
        } => format!(
            "HelloRetryRequest(ver=0x{negotiated_version:04x}, suite=0x{cipher_suite:04x}, requested={})",
            requested_group
                .map(|g| format!("0x{g:04x}"))
                .unwrap_or_else(|| "none".to_string())
        ),
        ProbeOutcome::TlsAlert { level, description } => {
            format!(
                "TLS Alert(level={level}, desc={description} [{}])",
                tls_alert_name(*description)
            )
        }
        ProbeOutcome::ConnectionReset(msg) => format!("TCP reset/EOF ({msg})"),
        ProbeOutcome::Timeout => "Timeout (probable middlebox blackhole/drop)".to_string(),
        ProbeOutcome::ConnectError(msg) => format!("TCP connect failed ({msg})"),
        ProbeOutcome::ProtocolError(msg) => format!("Protocol parse error ({msg})"),
    }
}

fn tls_alert_name(desc: u8) -> &'static str {
    match desc {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        22 => "record_overflow",
        40 => "handshake_failure",
        47 => "illegal_parameter",
        50 => "decode_error",
        70 => "protocol_version",
        80 => "internal_error",
        112 => "unrecognized_name",
        _ => "other",
    }
}

fn push_u16(buf: &mut Vec<u8>, val: u16) {
    buf.extend_from_slice(&val.to_be_bytes());
}

fn pseudo_random_32(salt: u64) -> [u8; 32] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x1234_5678_9ABC_DEF0);
    let mut state = nanos ^ salt;
    let mut out = [0u8; 32];
    for chunk in out.chunks_exact_mut(8) {
        // SplitMix64 for clean non-zero random handshake bytes
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        chunk.copy_from_slice(&z.to_be_bytes());
    }
    out
}
