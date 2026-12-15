pub mod cert;
pub mod probe;

use std::time::Duration;

use crate::cbom::schema::{
    Confidence, Ecosystem, Evidence, Finding, FindingCategory, RemediationEffort, Severity,
};
use crate::rules::signatures::{cipher_suite_label, named_group_label};
use crate::tls::cert::{CertKeyCategory, inspect_certificate};
use crate::tls::probe::{
    DifferentialDiagnosis, DifferentialProbeReport, describe_outcome, parse_target,
    run_differential_probe,
};

#[derive(Debug, Clone)]
pub struct TlsAuditOptions {
    pub timeout: Duration,
    pub inspect_cert: bool,
}

impl Default for TlsAuditOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(8),
            inspect_cert: true,
        }
    }
}

/// Audit a list of TLS targets concurrently and translate diagnostics into CBOM findings.
pub async fn audit_tls_targets(targets: &[String], opts: &TlsAuditOptions) -> Vec<Finding> {
    let mut handles = Vec::with_capacity(targets.len());

    for raw_target in targets {
        let raw = raw_target.clone();
        let options = opts.clone();
        handles.push(tokio::spawn(async move {
            audit_single_target(&raw, &options).await
        }));
    }

    let mut all_findings = Vec::new();
    for handle in handles {
        if let Ok(mut findings) = handle.await {
            all_findings.append(&mut findings);
        }
    }
    all_findings
}

async fn audit_single_target(raw_target: &str, opts: &TlsAuditOptions) -> Vec<Finding> {
    let (host, port) = match parse_target(raw_target) {
        Ok(parsed) => parsed,
        Err(err) => {
            return vec![Finding {
                id: "TLS-ERR-001".to_string(),
                title: "Invalid TLS target specification".to_string(),
                ecosystem: Ecosystem::Network,
                category: FindingCategory::TlsHandshake,
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                effort: RemediationEffort::Low,
                target: raw_target.to_string(),
                asset: raw_target.to_string(),
                algorithm: "N/A".to_string(),
                description: format!("Could not parse target '{raw_target}': {err}"),
                remediation: "Provide a valid `host` or `host:port` target.".to_string(),
                replacement: None,
                evidence: Vec::new(),
                priority_score: 0.0,
            }];
        }
    };

    let endpoint = format!("{host}:{port}");
    let probe_report = run_differential_probe(&host, port, opts.timeout).await;
    let reachable = !matches!(
        probe_report.diagnosis,
        DifferentialDiagnosis::Unreachable { .. }
    );

    let mut findings = vec![finding_from_differential_probe(&endpoint, &probe_report)];

    if opts.inspect_cert && reachable {
        match inspect_certificate(&host, port, opts.timeout).await {
            Ok(cert_info) => {
                findings.push(finding_from_cert(&endpoint, &cert_info));
            }
            Err(err) => {
                findings.push(Finding {
                    id: "X509-ERR-001".to_string(),
                    title: "X.509 certificate inspection failed".to_string(),
                    ecosystem: Ecosystem::Network,
                    category: FindingCategory::X509Certificate,
                    severity: Severity::Medium,
                    confidence: Confidence::Heuristic,
                    effort: RemediationEffort::Low,
                    target: endpoint.clone(),
                    asset: endpoint,
                    algorithm: "Unknown".to_string(),
                    description: format!("Unable to retrieve X.509 certificate chain: {err}"),
                    remediation: "Verify the endpoint serves a valid TLS certificate and accepts standard TLS 1.2/1.3 handshakes.".to_string(),
                    replacement: None,
                    evidence: Vec::new(),
                    priority_score: 0.0,
                });
            }
        }
    }

    findings
}

fn finding_from_differential_probe(endpoint: &str, report: &DifferentialProbeReport) -> Finding {
    let probe_evidence = vec![
        Evidence {
            location: format!("tls://{endpoint}"),
            signal: format!("Classical ClientHello ({} B)", report.classical_bytes),
            snippet: Some(describe_outcome(&report.classical)),
        },
        Evidence {
            location: format!("tls://{endpoint}"),
            signal: format!("Hybrid PQC ClientHello ({} B)", report.hybrid_bytes),
            snippet: Some(describe_outcome(&report.hybrid_pqc)),
        },
        Evidence {
            location: format!("tls://{endpoint}"),
            signal: format!("Padded Classical ClientHello ({} B)", report.padded_bytes),
            snippet: Some(describe_outcome(&report.classical_padded)),
        },
    ];

    match &report.diagnosis {
        DifferentialDiagnosis::PqcHybridReady {
            negotiated_group,
            cipher_suite,
            client_hello_bytes,
        } => Finding {
            id: "TLS-PQC-READY".to_string(),
            title: "TLS 1.3 Post-Quantum Hybrid Key Exchange Active".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::TlsHandshake,
            severity: Severity::Ready,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target: endpoint.to_string(),
            asset: endpoint.to_string(),
            algorithm: format!(
                "{} / {}",
                named_group_label(*negotiated_group),
                cipher_suite_label(*cipher_suite)
            ),
            description: format!(
                "Endpoint negotiated hybrid post-quantum key exchange {} and handled a {}-byte ClientHello without middlebox interference.",
                named_group_label(*negotiated_group),
                client_hello_bytes
            ),
            remediation: "Maintain current TLS 1.3 hybrid configuration and monitor upcoming ML-DSA certificate standards.".to_string(),
            replacement: None,
            evidence: probe_evidence,
            priority_score: 0.0,
        },
        DifferentialDiagnosis::MiddleboxBlocked {
            classical_group,
            payload_bytes,
            hybrid_failure,
            padded_failure,
        } => Finding {
            id: "TLS-MID-001".to_string(),
            title: "Middlebox / WAF Intolerance to Oversized PQC ClientHello".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::TlsMiddlebox,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Medium,
            target: endpoint.to_string(),
            asset: endpoint.to_string(),
            algorithm: classical_group
                .map(named_group_label)
                .unwrap_or_else(|| "Classical TLS".to_string()),
            description: format!(
                "Small classical ClientHello succeeded, but BOTH the {payload_bytes}-byte Hybrid PQC probe ({hybrid_failure}) and the size-matched padded classical probe ({padded_failure}) failed. This confirms an upstream firewall, WAF, or load balancer is dropping or resetting multi-packet TLS ClientHello frames (> 1.3 KB), which will break PQC-enabled browsers."
            ),
            remediation: "Inspect edge load balancers, WAFs, and DPI firewalls for TCP/TLS ClientHello fragmentation limits (MSS/MTU clamping or strict 1-packet inspection rules) and upgrade edge TLS termination to OpenSSL 3.5+ / NGINX 1.27+ / HAProxy 3.1+.".to_string(),
            replacement: Some("PQC-tolerant edge proxy (NGINX / HAProxy / Envoy with OpenSSL 3.5+ or BoringSSL)".to_string()),
            evidence: probe_evidence,
            priority_score: 0.0,
        },
        DifferentialDiagnosis::ClassicalOnlyTls13 {
            negotiated_group,
            cipher_suite,
            hybrid_hrr_requested,
        } => {
            let group_label = negotiated_group
                .map(named_group_label)
                .unwrap_or_else(|| "Classical ECDHE".to_string());
            let hrr_note = hybrid_hrr_requested
                .map(|g| format!(" (server issued HelloRetryRequest downgrading to {})", named_group_label(g)))
                .unwrap_or_default();

            Finding {
                id: "TLS-KEX-001".to_string(),
                title: "TLS 1.3 Endpoint Lacks Post-Quantum Hybrid Key Exchange".to_string(),
                ecosystem: Ecosystem::Network,
                category: FindingCategory::TlsHandshake,
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                effort: RemediationEffort::Low,
                target: endpoint.to_string(),
                asset: endpoint.to_string(),
                algorithm: format!("{group_label} / {}", cipher_suite_label(*cipher_suite)),
                description: format!(
                    "Endpoint supports TLS 1.3 and tolerates extended ClientHello frames, but negotiated only classical key exchange {group_label}{hrr_note}. Traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) interception."
                ),
                remediation: "Upgrade TLS terminator to OpenSSL 3.5+ (or BoringSSL/AWS-LC) and enable `X25519MLKEM768` as the preferred key-exchange group (e.g., NGINX `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`).".to_string(),
                replacement: Some("X25519MLKEM768 (0x11ec) via OpenSSL 3.5+ / BoringSSL / AWS-LC".to_string()),
                evidence: probe_evidence,
                priority_score: 0.0,
            }
        }
        DifferentialDiagnosis::LegacyTls12Only { cipher_suite } => Finding {
            id: "TLS-VER-001".to_string(),
            title: "Legacy TLS 1.2 Only — No TLS 1.3 or PQC Capability".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::TlsHandshake,
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Medium,
            target: endpoint.to_string(),
            asset: endpoint.to_string(),
            algorithm: format!("TLS 1.2 / {}", cipher_suite_label(*cipher_suite)),
            description: "Endpoint rejected TLS 1.3 and negotiated legacy TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.".to_string(),
            remediation: "Enable TLS 1.3 immediately on the load balancer/web server, upgrade to OpenSSL 3.5+, and configure `X25519MLKEM768`.".to_string(),
            replacement: Some("TLS 1.3 with X25519MLKEM768 (OpenSSL 3.5+ / NGINX / HAProxy)".to_string()),
            evidence: probe_evidence,
            priority_score: 0.0,
        },
        DifferentialDiagnosis::HandshakeRejected { reason } => Finding {
            id: "TLS-REJ-001".to_string(),
            title: "TLS Handshake Rejected by Endpoint".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::TlsHandshake,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target: endpoint.to_string(),
            asset: endpoint.to_string(),
            algorithm: "Rejected".to_string(),
            description: format!("Endpoint rejected the baseline TLS probe: {reason}."),
            remediation: "Verify SNI hostname, cipher suite policy, and TLS listener configuration on the target port.".to_string(),
            replacement: None,
            evidence: probe_evidence,
            priority_score: 0.0,
        },
        DifferentialDiagnosis::Unreachable { reason } => Finding {
            id: "TLS-NET-001".to_string(),
            title: "TLS Endpoint Unreachable".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::TlsHandshake,
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target: endpoint.to_string(),
            asset: endpoint.to_string(),
            algorithm: "Unreachable".to_string(),
            description: format!("Could not establish TCP/TLS connection to {endpoint}: {reason}."),
            remediation: "Verify DNS resolution, firewall rules, target port, and network connectivity.".to_string(),
            replacement: None,
            evidence: probe_evidence,
            priority_score: 0.0,
        },
    }
}

fn finding_from_cert(endpoint: &str, cert: &cert::CertInspection) -> Finding {
    let expiry_str = cert
        .not_after
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "unknown".to_string());

    let evidence = vec![
        Evidence {
            location: format!("tls://{endpoint}"),
            signal: format!("Leaf Subject: {}", cert.subject),
            snippet: Some(format!(
                "Issuer: {} | Expires: {} | Chain depth: {}",
                cert.issuer, expiry_str, cert.chain_len
            )),
        },
        Evidence {
            location: format!("tls://{endpoint}"),
            signal: format!("Public Key: {}", cert.public_key_algorithm),
            snippet: Some(format!("Signature Algorithm: {}", cert.signature_algorithm)),
        },
    ];

    if cert.is_expired {
        return Finding {
            id: "X509-EXP-001".to_string(),
            title: "Expired X.509 Server Certificate".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::X509Certificate,
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target: endpoint.to_string(),
            asset: format!("{endpoint} ({})", cert.subject),
            algorithm: format!("{} / {}", cert.public_key_algorithm, cert.signature_algorithm),
            description: format!("Server certificate expired on {expiry_str}."),
            remediation: "Renew certificate immediately via ACME/CA automation and adopt crypto-agile issuance (P-384 / RSA-3072 interim, ML-DSA when CA-supported).".to_string(),
            replacement: Some("Valid ACME-automated certificate (ECDSA P-384 interim -> ML-DSA)".to_string()),
            evidence,
            priority_score: 0.0,
        };
    }

    let algo_str = format!(
        "{} / {}",
        cert.public_key_algorithm, cert.signature_algorithm
    );

    match cert.key_category {
        CertKeyCategory::PqcReady => Finding {
            id: "X509-PQC-READY".to_string(),
            title: "Post-Quantum X.509 Certificate Detected".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::X509Certificate,
            severity: Severity::Ready,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target: endpoint.to_string(),
            asset: format!("{endpoint} ({})", cert.subject),
            algorithm: algo_str,
            description: "Endpoint presents a post-quantum signature certificate (ML-DSA / SLH-DSA).".to_string(),
            remediation: "Keep automated certificate lifecycle management active.".to_string(),
            replacement: None,
            evidence,
            priority_score: 0.0,
        },
        CertKeyCategory::EcdsaP256 => Finding {
            id: "X509-ECC-001".to_string(),
            title: "X.509 Certificate Uses 256-bit ECDSA (P-256) Facing Trust Deprecation".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::X509Certificate,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target: endpoint.to_string(),
            asset: format!("{endpoint} ({})", cert.subject),
            algorithm: algo_str,
            description: format!(
                "Leaf certificate uses {} (expires {expiry_str}). 256-bit elliptic curves face heightened cryptanalytic risk and planned browser/OS trust retirement.",
                cert.public_key_algorithm
            ),
            remediation: "Automate short-lived ACME renewal, transition interim certificates to ECDSA P-384 or RSA-3072, and enable dual-certificate readiness for ML-DSA issuance.".to_string(),
            replacement: Some("ECDSA P-384 / RSA-3072 (interim) -> ML-DSA-65 (FIPS 204)".to_string()),
            evidence,
            priority_score: 0.0,
        },
        CertKeyCategory::RsaWeak => Finding {
            id: "X509-RSA-001".to_string(),
            title: "Weak RSA Key (< 2048-bit) in X.509 Certificate".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::X509Certificate,
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target: endpoint.to_string(),
            asset: format!("{endpoint} ({})", cert.subject),
            algorithm: algo_str,
            description: format!("Leaf certificate uses weak key {}.", cert.public_key_algorithm),
            remediation: "Reissue certificate immediately with stronger keys (ECDSA P-384 / RSA-3072 interim) and plan ML-DSA migration.".to_string(),
            replacement: Some("ECDSA P-384 / RSA-3072 interim -> ML-DSA-65".to_string()),
            evidence,
            priority_score: 0.0,
        },
        CertKeyCategory::Rsa2048 => Finding {
            id: "X509-RSA-002".to_string(),
            title: "X.509 Certificate Uses Classical RSA-2048".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::X509Certificate,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target: endpoint.to_string(),
            asset: format!("{endpoint} ({})", cert.subject),
            algorithm: algo_str,
            description: format!(
                "Leaf certificate uses RSA-2048 (expires {expiry_str}), vulnerable to Shor's algorithm and scheduled for post-quantum phase-out."
            ),
            remediation: "Ensure ACME/CLM automation supports rapid algorithm switching; upgrade interim keys to RSA-3072/ECDSA P-384 and track CA ML-DSA profiles.".to_string(),
            replacement: Some("RSA-3072 / ECDSA P-384 (interim) -> ML-DSA-65 (FIPS 204)".to_string()),
            evidence,
            priority_score: 0.0,
        },
        CertKeyCategory::EcdsaP384OrHigher
        | CertKeyCategory::Rsa3072OrHigher
        | CertKeyCategory::Ed25519
        | CertKeyCategory::Unknown => Finding {
            id: "X509-CLS-001".to_string(),
            title: "Classical X.509 Certificate (Interim Transitional Posture)".to_string(),
            ecosystem: Ecosystem::Network,
            category: FindingCategory::X509Certificate,
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Medium,
            target: endpoint.to_string(),
            asset: format!("{endpoint} ({})", cert.subject),
            algorithm: algo_str,
            description: format!(
                "Leaf certificate uses classical {} (expires {expiry_str}). Stronger than P-256/RSA-2048 as a transitional control, but still requires migration to PQC signatures (ML-DSA).",
                cert.public_key_algorithm
            ),
            remediation: "Maintain short certificate validity periods and verify CA/proxy support for ML-DSA-65 / hybrid certificates.".to_string(),
            replacement: Some("ML-DSA-65 (FIPS 204) once supported by public CAs/browsers".to_string()),
            evidence,
            priority_score: 0.0,
        },
    }
}
