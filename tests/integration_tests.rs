use std::fs;
use std::time::Duration;

use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use pqc_guard::auditors::{AuditOptions, audit_repository};
use pqc_guard::cbom::render::{RenderOptions, render_report};
use pqc_guard::cbom::schema::{CbomReport, Confidence, Severity};
use pqc_guard::cli::OutputFormat;
use pqc_guard::rules::signatures::{GROUP_X25519, GROUP_X25519_MLKEM768};
use pqc_guard::tls::probe::{
    DifferentialDiagnosis, ProbeMode, build_client_hello, build_x25519_mlkem768_key_share,
    parse_target, run_differential_probe,
};

/// Build a synthetic TLS ServerHello record for deterministic mock-server testing.
fn build_mock_server_hello(
    tls_version: u16,
    cipher_suite: u16,
    key_share_group: Option<u16>,
) -> Vec<u8> {
    let mut extensions = Vec::new();
    if tls_version == 0x0304 {
        // supported_versions (0x002b)
        extensions.extend_from_slice(&0x002bu16.to_be_bytes());
        extensions.extend_from_slice(&2u16.to_be_bytes());
        extensions.extend_from_slice(&0x0304u16.to_be_bytes());
    }
    if let Some(group) = key_share_group {
        // key_share (0x0033): NamedGroup (2B) + key_exchange length (2B) + dummy 32B share
        extensions.extend_from_slice(&0x0033u16.to_be_bytes());
        extensions.extend_from_slice(&(4u16 + 32).to_be_bytes());
        extensions.extend_from_slice(&group.to_be_bytes());
        extensions.extend_from_slice(&32u16.to_be_bytes());
        extensions.extend_from_slice(&[0x11; 32]);
    }

    let mut body = Vec::new();
    // Legacy version TLS 1.2
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    // Server random (32 bytes, non-HRR)
    body.extend_from_slice(&[0x22; 32]);
    // Legacy session ID length = 0
    body.push(0);
    // Cipher suite
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    // Compression method = null
    body.push(0);
    // Extensions
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let hs_len = body.len();
    let mut record = Vec::new();
    record.push(0x16); // Handshake
    record.extend_from_slice(&0x0303u16.to_be_bytes());
    record.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
    record.push(0x02); // ServerHello
    record.push(((hs_len >> 16) & 0xff) as u8);
    record.push(((hs_len >> 8) & 0xff) as u8);
    record.push((hs_len & 0xff) as u8);
    record.extend_from_slice(&body);
    record
}

#[test]
fn mlkem768_key_share_satisfies_fips203_modulus_and_padding_matches_length() {
    let share = build_x25519_mlkem768_key_share();
    assert_eq!(share.len(), 1216);

    // FIPS 203 Section 7.2: all 768 12-bit coefficients in first 1152 bytes must be < 3329.
    for triple in share[..1152].as_chunks::<3>().0 {
        let c0 = (triple[0] as u16) | (((triple[1] & 0x0f) as u16) << 8);
        let c1 = ((triple[1] >> 4) as u16) | ((triple[2] as u16) << 4);
        assert!(c0 < 3329, "coefficient c0={c0} violates FIPS 203 q=3329");
        assert!(c1 < 3329, "coefficient c1={c1} violates FIPS 203 q=3329");
    }

    let classical = build_client_hello("example.com", ProbeMode::Classical, None);
    let hybrid = build_client_hello("example.com", ProbeMode::HybridPqc, None);
    let padded = build_client_hello(
        "example.com",
        ProbeMode::ClassicalPadded,
        Some(hybrid.len()),
    );

    assert!(classical.len() < 400);
    assert!(hybrid.len() > 1400);
    assert_eq!(hybrid.len(), padded.len());
}

#[test]
fn target_parser_normalizes_urls_ports_and_ipv6() {
    assert_eq!(
        parse_target("example.com").unwrap(),
        ("example.com".to_string(), 443)
    );
    assert_eq!(
        parse_target("https://api.example.com:8443/v1").unwrap(),
        ("api.example.com".to_string(), 8443)
    );
    assert_eq!(
        parse_target("[::1]:9443").unwrap(),
        ("::1".to_string(), 9443)
    );
}

#[tokio::test]
async fn differential_probe_detects_pqc_hybrid_ready_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        for _ in 0..3 {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                // Check if ClientHello offers 0x11ec in its bytes
                let offers_pqc = buf[..n].windows(2).any(|w| w == 0x11ecu16.to_be_bytes());
                let resp = if offers_pqc {
                    build_mock_server_hello(0x0304, 0x1302, Some(GROUP_X25519_MLKEM768))
                } else {
                    build_mock_server_hello(0x0304, 0x1302, Some(GROUP_X25519))
                };
                let _ = sock.write_all(&resp).await;
            }
        }
    });

    let report = run_differential_probe("127.0.0.1", port, Duration::from_secs(3)).await;
    server.abort();

    assert_eq!(
        report.diagnosis,
        DifferentialDiagnosis::PqcHybridReady {
            negotiated_group: GROUP_X25519_MLKEM768,
            cipher_suite: 0x1302,
            client_hello_bytes: report.hybrid_bytes,
        }
    );
}

#[tokio::test]
async fn differential_probe_isolates_middlebox_packet_size_blocking() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    // Mock middlebox: permits small ClientHello (< 1000 B), immediately drops oversized frames.
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n < 1000 {
                    let resp = build_mock_server_hello(0x0304, 0x1301, Some(GROUP_X25519));
                    let _ = sock.write_all(&resp).await;
                } else {
                    drop(sock);
                }
            }
        }
    });

    let report = run_differential_probe("127.0.0.1", port, Duration::from_secs(3)).await;
    server.abort();

    assert!(
        matches!(
            report.diagnosis,
            DifferentialDiagnosis::MiddleboxBlocked { .. }
        ),
        "expected MiddleboxBlocked diagnosis, got {:?}",
        report.diagnosis
    );
}

#[tokio::test]
async fn differential_probe_detects_legacy_tls12_only() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        for _ in 0..3 {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = build_mock_server_hello(0x0303, 0xc02f, None);
                let _ = sock.write_all(&resp).await;
            }
        }
    });

    let report = run_differential_probe("127.0.0.1", port, Duration::from_secs(3)).await;
    server.abort();

    assert_eq!(
        report.diagnosis,
        DifferentialDiagnosis::LegacyTls12Only {
            cipher_suite: 0xc02f
        }
    );
}

#[test]
fn two_signal_static_auditors_detect_and_differentiate_all_four_ecosystems() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // 1. Node.js fixture (Signal-1 + Signal-2 on jsonwebtoken, Signal-1 only on elliptic)
    fs::write(
        root.join("package.json"),
        r#"{
  "name": "demo-app",
  "engines": { "node": ">=18.17.0" },
  "dependencies": {
    "jsonwebtoken": "^9.0.2",
    "elliptic": "^6.5.4"
  }
}"#,
    )
    .unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/auth.ts"),
        "import jwt from 'jsonwebtoken';\nexport const sign = (p: object, k: string) => jwt.sign(p, k, { algorithm: 'ES256' });\n",
    )
    .unwrap();

    // 2. PHP fixture
    fs::write(
        root.join("composer.json"),
        r#"{
  "require": {
    "php": "^8.1",
    "firebase/php-jwt": "^6.10"
  }
}"#,
    )
    .unwrap();
    fs::write(
        root.join("TokenService.php"),
        "<?php\n$jwt = JWT::encode($payload, $key, 'ES256');\n",
    )
    .unwrap();

    // 3. Python fixture
    fs::write(
        root.join("pyproject.toml"),
        r#"[project]
name = "py-svc"
requires-python = ">=3.10"
dependencies = [
    "cryptography==42.0.5",
    "python-jose==3.3.0"
]
"#,
    )
    .unwrap();
    fs::write(
        root.join("auth.py"),
        "from jose import jwt\ntoken = jwt.encode({'sub': '1'}, key, algorithm='ES256')\n",
    )
    .unwrap();

    // 4. Rust fixture (rustls misconfigured with ring + p256 confirmed + ml-kem ready)
    fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "demo-rs"
version = "0.1.0"
edition = "2024"

[dependencies]
rustls = { version = "0.23", default-features = false, features = ["ring"] }
p256 = "0.13"
ml-kem = "0.2"
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/crypto.rs"),
        "use p256::ecdsa::SigningKey;\npub fn key() {}\n",
    )
    .unwrap();

    let findings = audit_repository(root, &AuditOptions::default()).unwrap();

    // Node.js assertions: two-signal discrimination
    let node_jwt = findings.iter().find(|f| f.id == "NODE-DEP-001").unwrap();
    assert_eq!(node_jwt.confidence, Confidence::Confirmed);
    assert_eq!(node_jwt.severity, Severity::High);
    assert!(
        node_jwt
            .evidence
            .iter()
            .any(|e| e.location.contains("auth.ts:2"))
    );

    let node_elliptic = findings.iter().find(|f| f.id == "NODE-DEP-003").unwrap();
    assert_eq!(node_elliptic.confidence, Confidence::Heuristic);
    assert_eq!(node_elliptic.severity, Severity::High);

    assert!(
        findings
            .iter()
            .any(|f| f.id == "NODE-RT-001" && f.severity == Severity::Critical)
    );

    // PHP assertions
    assert!(
        findings
            .iter()
            .any(|f| f.id == "PHP-RT-001" && f.severity == Severity::Critical)
    );
    assert!(
        findings
            .iter()
            .any(|f| f.id == "PHP-DEP-001" && f.confidence == Confidence::Confirmed)
    );

    // Python assertions
    assert!(
        findings
            .iter()
            .any(|f| f.id == "PY-DEP-001" && f.confidence == Confidence::Confirmed)
    );
    assert!(
        findings
            .iter()
            .any(|f| f.id == "PY-DEP-003" && f.severity == Severity::Critical)
    );

    // Rust assertions
    assert!(
        findings
            .iter()
            .any(|f| f.id == "RUST-TLS-001" && f.severity == Severity::High)
    );
    assert!(
        findings
            .iter()
            .any(|f| f.id == "RUST-DEP-003" && f.severity == Severity::Critical)
    );
    assert!(
        findings
            .iter()
            .any(|f| f.id == "RUST-PQC-READY-002" && f.severity == Severity::Ready)
    );

    // CBOM report & renderers verification
    let mut report = CbomReport::new();
    report.add_target(root.display().to_string());
    report.extend_findings(findings);
    report.finalize();

    assert!(report.summary.critical >= 3);
    assert!(report.summary.ready >= 1);
    assert!(report.summary.readiness_score < 60);

    let json = render_report(
        &report,
        OutputFormat::Json,
        &RenderOptions { use_color: false },
    )
    .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["schema_version"], "1.0.0");

    let md = render_report(
        &report,
        OutputFormat::Markdown,
        &RenderOptions { use_color: false },
    )
    .unwrap();
    assert!(md.contains("# Post-Quantum Cryptography (PQC) Readiness Report (CBOM)"));
    assert!(md.contains("Prioritized Remediation Roadmap"));
    assert!(md.contains("NODE-DEP-001"));

    // SARIF v2.1.0 verification (GitHub Code Scanning compatibility)
    let sarif_str = render_report(
        &report,
        OutputFormat::Sarif,
        &RenderOptions { use_color: false },
    )
    .unwrap();
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "pqc-guard");

    let sarif_results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!sarif_results.is_empty());
    // READY controls must not be emitted as security alerts in SARIF results.
    assert!(
        !sarif_results
            .iter()
            .any(|r| r["ruleId"] == "RUST-PQC-READY-002")
    );
    // Signal-2 source code line should be prioritized as the primary SARIF location for PR annotations.
    let node_jwt_sarif = sarif_results
        .iter()
        .find(|r| r["ruleId"] == "NODE-DEP-001")
        .unwrap();
    assert_eq!(
        node_jwt_sarif["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/auth.ts"
    );
    assert_eq!(
        node_jwt_sarif["locations"][0]["physicalLocation"]["region"]["startLine"],
        2
    );
    assert!(
        node_jwt_sarif["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .is_some_and(|h| h.len() == 16)
    );

    let sarif_rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let crit_rule = sarif_rules
        .iter()
        .find(|r| r["id"] == "NODE-RT-001")
        .unwrap();
    assert_eq!(crit_rule["properties"]["security-severity"], "9.0");
}
