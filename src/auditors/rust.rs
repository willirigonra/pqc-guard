use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Result;
use semver::Version;

use crate::auditors::{
    DetectedDependency, EcosystemAuditor, collect_signal_patterns, evaluate_dependency_rules,
    extract_semver_floor, relative_display, scan_source_signals, walk_project_files,
};
use crate::cbom::schema::{
    Confidence, Ecosystem, Evidence, Finding, FindingCategory, RemediationEffort, Severity,
};

const RUST_EXTENSIONS: &[&str] = &["rs"];

pub struct RustAuditor;

impl EcosystemAuditor for RustAuditor {
    fn audit(&self, root: &Path) -> Result<Vec<Finding>> {
        let mut dependencies: BTreeMap<String, DetectedDependency> = BTreeMap::new();
        let mut rustls_findings = Vec::new();
        let mut detected_project = false;

        for path in walk_project_files(root) {
            let Some(fname) = path.file_name().and_then(|f| f.to_str()) else {
                continue;
            };
            match fname {
                "Cargo.toml" => {
                    detected_project = true;
                    parse_cargo_toml(root, &path, &mut dependencies, &mut rustls_findings);
                }
                "Cargo.lock" => {
                    detected_project = true;
                    parse_cargo_lock(root, &path, &mut dependencies);
                }
                _ => {}
            }
        }

        if !detected_project {
            return Ok(Vec::new());
        }

        let patterns = collect_signal_patterns(Ecosystem::Rust);
        let signal2 = scan_source_signals(root, RUST_EXTENSIONS, &patterns);

        let mut findings = rustls_findings;
        findings.extend(evaluate_dependency_rules(
            root,
            Ecosystem::Rust,
            &dependencies,
            &signal2,
        ));
        Ok(findings)
    }
}

fn parse_cargo_toml(
    root: &Path,
    path: &Path,
    deps: &mut BTreeMap<String, DetectedDependency>,
    rustls_findings: &mut Vec<Finding>,
) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(doc) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    let rel = relative_display(root, path);

    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = doc.get(section).and_then(toml::Value::as_table) {
            extract_cargo_dep_table(root, &rel, table, deps, rustls_findings);
        }
    }

    if let Some(ws_deps) = doc
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        extract_cargo_dep_table(root, &rel, ws_deps, deps, rustls_findings);
    }
}

fn extract_cargo_dep_table(
    root: &Path,
    rel: &str,
    table: &toml::map::Map<String, toml::Value>,
    deps: &mut BTreeMap<String, DetectedDependency>,
    rustls_findings: &mut Vec<Finding>,
) {
    for (name, val) in table {
        let (ver_spec, features, default_features) = match val {
            toml::Value::String(s) => (s.clone(), Vec::new(), true),
            toml::Value::Table(tbl) => {
                let ver = tbl
                    .get("version")
                    .and_then(toml::Value::as_str)
                    .unwrap_or("*")
                    .to_string();
                let feats: Vec<String> = tbl
                    .get("features")
                    .and_then(toml::Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(toml::Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let def_feats = tbl
                    .get("default-features")
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(true);
                (ver, feats, def_feats)
            }
            _ => ("*".to_string(), Vec::new(), true),
        };

        let key = name.to_ascii_lowercase();

        // Special high-precision analysis for `rustls`: inspect version + `aws_lc_rs` vs `ring`.
        if key == "rustls" {
            evaluate_rustls_config(
                root,
                rel,
                &ver_spec,
                &features,
                default_features,
                rustls_findings,
            );
        }

        deps.entry(key).or_insert_with(|| DetectedDependency {
            name: name.clone(),
            version_spec: ver_spec,
            source_file: rel.to_string(),
            from_lockfile: false,
        });
    }
}

fn evaluate_rustls_config(
    root: &Path,
    rel: &str,
    ver_spec: &str,
    features: &[String],
    default_features: bool,
    out: &mut Vec<Finding>,
) {
    let target = root.display().to_string();
    let parsed_ver = extract_semver_floor(ver_spec);
    let min_pqc = Version::new(0, 23, 0);

    let has_aws_lc = features
        .iter()
        .any(|f| f == "aws_lc_rs" || f == "aws-lc-rs");
    let has_ring_only = !has_aws_lc && !default_features && features.iter().any(|f| f == "ring");

    let is_modern = parsed_ver.as_ref().is_some_and(|v| v >= &min_pqc);

    if is_modern && (has_aws_lc || default_features) && !has_ring_only {
        out.push(Finding {
            id: "RUST-TLS-READY".to_string(),
            title: format!("PQC-Capable `rustls` Configuration ({ver_spec})"),
            ecosystem: Ecosystem::Rust,
            category: FindingCategory::Dependency,
            severity: Severity::Ready,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target,
            asset: format!("rustls@{ver_spec}"),
            algorithm: "TLS 1.3 X25519MLKEM768 (aws-lc-rs)".to_string(),
            description: format!(
                "`rustls` ({ver_spec}) with `aws_lc_rs` enabled supports post-quantum hybrid key exchange (`X25519MLKEM768`) in TLS 1.3."
            ),
            remediation: "Keep `rustls` and `aws-lc-rs` updated to maintain FIPS 203 compliance.".to_string(),
            replacement: None,
            evidence: vec![Evidence {
                location: rel.to_string(),
                signal: format!("Cargo.toml rustls = \"{ver_spec}\" (aws_lc_rs enabled)"),
                snippet: None,
            }],
            priority_score: 0.0,
        });
    } else {
        let reason = if !is_modern {
            format!(
                "`rustls` ({ver_spec}) is below 0.23 and lacks `aws-lc-rs` / `X25519MLKEM768` support."
            )
        } else {
            "`rustls` has `default-features = false` with `ring` selected instead of `aws_lc_rs`, disabling post-quantum hybrid TLS 1.3 (`X25519MLKEM768`).".to_string()
        };

        out.push(Finding {
            id: "RUST-TLS-001".to_string(),
            title: "Rustls Configured Without Post-Quantum `aws-lc-rs` Provider".to_string(),
            ecosystem: Ecosystem::Rust,
            category: FindingCategory::Dependency,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target,
            asset: format!("rustls@{ver_spec}"),
            algorithm: "Classical TLS (ring / legacy rustls)".to_string(),
            description: reason,
            remediation: "Upgrade to `rustls >= 0.23` and enable the `aws_lc_rs` feature to activate `X25519MLKEM768` hybrid key exchange.".to_string(),
            replacement: Some("rustls = { version = \"0.23\", features = [\"aws_lc_rs\"] }".to_string()),
            evidence: vec![Evidence {
                location: rel.to_string(),
                signal: format!("Cargo.toml rustls = \"{ver_spec}\" (features: {:?})", features),
                snippet: None,
            }],
            priority_score: 0.0,
        });
    }
}

fn parse_cargo_lock(root: &Path, path: &Path, deps: &mut BTreeMap<String, DetectedDependency>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(doc) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    let rel = relative_display(root, path);

    if let Some(packages) = doc.get("package").and_then(toml::Value::as_array) {
        for pkg in packages {
            let Some(name) = pkg.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let version = pkg
                .get("version")
                .and_then(toml::Value::as_str)
                .unwrap_or("unknown");
            let key = name.to_ascii_lowercase();
            deps.insert(
                key,
                DetectedDependency {
                    name: name.to_string(),
                    version_spec: version.to_string(),
                    source_file: rel.clone(),
                    from_lockfile: true,
                },
            );
        }
    }
}
