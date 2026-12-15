use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Result;
use semver::Version;
use serde_json::Value;

use crate::auditors::{
    DetectedDependency, EcosystemAuditor, collect_signal_patterns, evaluate_dependency_rules,
    extract_semver_floor, relative_display, scan_docker_base_images, scan_source_signals,
    walk_project_files,
};
use crate::cbom::schema::{
    Confidence, Ecosystem, Evidence, Finding, FindingCategory, RemediationEffort, Severity,
};

const NODE_EXTENSIONS: &[&str] = &["js", "ts", "mjs", "cjs", "jsx", "tsx"];

pub struct NodeAuditor;

impl EcosystemAuditor for NodeAuditor {
    fn audit(&self, root: &Path) -> Result<Vec<Finding>> {
        let mut dependencies: BTreeMap<String, DetectedDependency> = BTreeMap::new();
        let mut runtime_findings = Vec::new();
        let mut detected_project = false;

        for path in walk_project_files(root) {
            let Some(fname) = path.file_name().and_then(|f| f.to_str()) else {
                continue;
            };
            match fname {
                "package.json" => {
                    detected_project = true;
                    parse_package_json(root, &path, &mut dependencies, &mut runtime_findings);
                }
                "package-lock.json" => {
                    detected_project = true;
                    parse_package_lock(root, &path, &mut dependencies);
                }
                "yarn.lock" => {
                    detected_project = true;
                    parse_yarn_lock(root, &path, &mut dependencies);
                }
                "pnpm-lock.yaml" => {
                    detected_project = true;
                    parse_pnpm_lock(root, &path, &mut dependencies);
                }
                ".nvmrc" | ".node-version" => {
                    detected_project = true;
                    parse_nvmrc(root, &path, &mut runtime_findings);
                }
                _ => {}
            }
        }

        // Audit Node.js base images in Dockerfiles.
        for (rel_path, line_no, image) in scan_docker_base_images(root) {
            if let Some(tag) = extract_node_docker_tag(&image) {
                detected_project = true;
                if let Some(finding) = evaluate_node_runtime(
                    root,
                    &format!("{rel_path}:{line_no}"),
                    &format!("Docker image `{image}`"),
                    &tag,
                ) {
                    runtime_findings.push(finding);
                }
            }
        }

        if !detected_project {
            return Ok(Vec::new());
        }

        let patterns = collect_signal_patterns(Ecosystem::NodeJs);
        let signal2 = scan_source_signals(root, NODE_EXTENSIONS, &patterns);

        let mut findings = runtime_findings;
        findings.extend(evaluate_dependency_rules(
            root,
            Ecosystem::NodeJs,
            &dependencies,
            &signal2,
        ));
        Ok(findings)
    }
}

fn parse_package_json(
    root: &Path,
    path: &Path,
    deps: &mut BTreeMap<String, DetectedDependency>,
    runtime_findings: &mut Vec<Finding>,
) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<Value>(&content) else {
        return;
    };
    let rel = relative_display(root, path);

    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(obj) = json.get(section).and_then(Value::as_object) {
            for (name, ver) in obj {
                if let Some(ver_str) = ver.as_str() {
                    let key = name.to_ascii_lowercase();
                    deps.entry(key).or_insert_with(|| DetectedDependency {
                        name: name.clone(),
                        version_spec: ver_str.to_string(),
                        source_file: rel.clone(),
                        from_lockfile: false,
                    });
                }
            }
        }
    }

    if let Some(node_engine) = json
        .get("engines")
        .and_then(|e| e.get("node"))
        .and_then(Value::as_str)
        && let Some(finding) = evaluate_node_runtime(
            root,
            &rel,
            &format!("package.json engines.node `{node_engine}`"),
            node_engine,
        )
    {
        runtime_findings.push(finding);
    }
}

fn parse_package_lock(root: &Path, path: &Path, deps: &mut BTreeMap<String, DetectedDependency>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<Value>(&content) else {
        return;
    };
    let rel = relative_display(root, path);

    // npm lockfile v2/v3 `packages` map
    if let Some(packages) = json.get("packages").and_then(Value::as_object) {
        for (pkg_path, meta) in packages {
            let Some(name) = pkg_path.rsplit("node_modules/").next() else {
                continue;
            };
            if name.is_empty() || pkg_path.is_empty() {
                continue;
            }
            if let Some(ver) = meta.get("version").and_then(Value::as_str) {
                let key = name.to_ascii_lowercase();
                deps.insert(
                    key,
                    DetectedDependency {
                        name: name.to_string(),
                        version_spec: ver.to_string(),
                        source_file: rel.clone(),
                        from_lockfile: true,
                    },
                );
            }
        }
    }

    // npm lockfile v1 `dependencies` map
    if let Some(lock_deps) = json.get("dependencies").and_then(Value::as_object) {
        for (name, meta) in lock_deps {
            if let Some(ver) = meta.get("version").and_then(Value::as_str) {
                let key = name.to_ascii_lowercase();
                deps.entry(key).or_insert_with(|| DetectedDependency {
                    name: name.clone(),
                    version_spec: ver.to_string(),
                    source_file: rel.clone(),
                    from_lockfile: true,
                });
            }
        }
    }
}

fn parse_yarn_lock(root: &Path, path: &Path, deps: &mut BTreeMap<String, DetectedDependency>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let rel = relative_display(root, path);
    let mut current_pkg: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && trimmed.ends_with(':') {
            let header = trimmed.trim_end_matches(':').trim_matches('"');
            let first_entry = header
                .split(',')
                .next()
                .unwrap_or(header)
                .trim()
                .trim_matches('"');
            if let Some(pkg_name) = strip_npm_version_suffix(first_entry) {
                current_pkg = Some(pkg_name.to_string());
            } else {
                current_pkg = None;
            }
        } else if let Some(pkg) = &current_pkg
            && let Some(rest) = trimmed.strip_prefix("version")
        {
            let ver = rest.trim_start_matches([':', ' ']).trim_matches('"').trim();
            if !ver.is_empty() {
                deps.insert(
                    pkg.to_ascii_lowercase(),
                    DetectedDependency {
                        name: pkg.clone(),
                        version_spec: ver.to_string(),
                        source_file: rel.clone(),
                        from_lockfile: true,
                    },
                );
            }
            current_pkg = None;
        }
    }
}

fn parse_pnpm_lock(root: &Path, path: &Path, deps: &mut BTreeMap<String, DetectedDependency>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let rel = relative_display(root, path);

    for line in content.lines() {
        let trimmed = line.trim().trim_matches('\'').trim_matches('"');
        // pnpm v6/v9 entries look like `  jsonwebtoken@9.0.2:` or `  /jsonwebtoken@9.0.2:`
        if let Some(entry) = trimmed.strip_suffix(':') {
            let clean = entry.trim_start_matches('/');
            if let Some((pkg, ver)) = split_at_last_at(clean)
                && ver.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                let clean_ver = ver.split('(').next().unwrap_or(ver);
                deps.insert(
                    pkg.to_ascii_lowercase(),
                    DetectedDependency {
                        name: pkg.to_string(),
                        version_spec: clean_ver.to_string(),
                        source_file: rel.clone(),
                        from_lockfile: true,
                    },
                );
            }
        }
    }
}

fn parse_nvmrc(root: &Path, path: &Path, runtime_findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return;
    }
    let rel = relative_display(root, path);
    if let Some(finding) = evaluate_node_runtime(
        root,
        &rel,
        &format!("Node version pin `{trimmed}`"),
        trimmed,
    ) {
        runtime_findings.push(finding);
    }
}

fn evaluate_node_runtime(
    root: &Path,
    location: &str,
    signal: &str,
    version_spec: &str,
) -> Option<Finding> {
    let ver = extract_semver_floor(version_spec)?;
    let min_v22 = Version::new(22, 20, 0);
    let target = root.display().to_string();

    // Node.js >= 22.20.0 (LTS) or Node.js >= 24.0.0 ships OpenSSL 3.5+ with X25519MLKEM768.
    let pqc_capable = (ver.major == 22 && ver >= min_v22) || ver.major >= 24;

    if pqc_capable {
        return Some(Finding {
            id: "NODE-RT-READY".to_string(),
            title: format!("PQC-Capable Node.js Runtime Configured ({version_spec})"),
            ecosystem: Ecosystem::NodeJs,
            category: FindingCategory::Runtime,
            severity: Severity::Ready,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target,
            asset: format!("node@{version_spec}"),
            algorithm: "OpenSSL 3.5+ / X25519MLKEM768".to_string(),
            description: format!(
                "Node.js runtime `{version_spec}` supports native OpenSSL 3.5+ with hybrid post-quantum TLS 1.3 (`X25519MLKEM768`)."
            ),
            remediation:
                "Verify production containers do not override TLS groups to classical-only curves."
                    .to_string(),
            replacement: None,
            evidence: vec![Evidence {
                location: location.to_string(),
                signal: signal.to_string(),
                snippet: None,
            }],
            priority_score: 0.0,
        });
    }

    let severity = if ver.major < 20 {
        Severity::Critical
    } else {
        Severity::High
    };

    Some(Finding {
        id: "NODE-RT-001".to_string(),
        title: format!("Node.js Runtime Lacks Native OpenSSL 3.5+ / PQC Support ({version_spec})"),
        ecosystem: Ecosystem::NodeJs,
        category: FindingCategory::Runtime,
        severity,
        confidence: Confidence::Confirmed,
        effort: RemediationEffort::Medium,
        target,
        asset: format!("node@{version_spec}"),
        algorithm: "Pre-OpenSSL 3.5 TLS / Classical ECDHE".to_string(),
        description: format!(
            "Configured Node.js version `{version_spec}` (floor {ver}) predates OpenSSL 3.5+ integration (`>= 22.20.0` or `>= 24.x`), preventing native `X25519MLKEM768` TLS 1.3 negotiation and ML-KEM/ML-DSA APIs."
        ),
        remediation: "Upgrade Node.js runtime, `.nvmrc`, `engines.node`, and Docker base images to `node >= 22.20.0` (LTS) or `node >= 24.x`.".to_string(),
        replacement: Some("Node.js >= 22.20.0 LTS or Node.js >= 24.x (OpenSSL 3.5+)".to_string()),
        evidence: vec![Evidence {
            location: location.to_string(),
            signal: signal.to_string(),
            snippet: None,
        }],
        priority_score: 0.0,
    })
}

fn extract_node_docker_tag(image: &str) -> Option<String> {
    let lower = image.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    let (repo, tag) = base.split_once(':')?;
    if repo == "node" {
        Some(tag.to_string())
    } else {
        None
    }
}

fn strip_npm_version_suffix(entry: &str) -> Option<&str> {
    // Handle scoped packages like `@noble/post-quantum@^0.4.0`
    if let Some(rest) = entry.strip_prefix('@') {
        let idx = rest.find('@')?;
        Some(&entry[..idx + 1])
    } else {
        let idx = entry.find('@')?;
        Some(&entry[..idx])
    }
}

fn split_at_last_at(entry: &str) -> Option<(&str, &str)> {
    let idx = entry.rfind('@')?;
    if idx == 0 {
        return None;
    }
    Some((&entry[..idx], &entry[idx + 1..]))
}
