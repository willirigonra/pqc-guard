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

const PHP_EXTENSIONS: &[&str] = &["php"];

pub struct PhpAuditor;

impl EcosystemAuditor for PhpAuditor {
    fn audit(&self, root: &Path) -> Result<Vec<Finding>> {
        let mut dependencies: BTreeMap<String, DetectedDependency> = BTreeMap::new();
        let mut runtime_findings = Vec::new();
        let mut detected_project = false;

        for path in walk_project_files(root) {
            let Some(fname) = path.file_name().and_then(|f| f.to_str()) else {
                continue;
            };
            match fname {
                "composer.json" => {
                    detected_project = true;
                    parse_composer_json(root, &path, &mut dependencies, &mut runtime_findings);
                }
                "composer.lock" => {
                    detected_project = true;
                    parse_composer_lock(root, &path, &mut dependencies);
                }
                _ => {}
            }
        }

        for (rel_path, line_no, image) in scan_docker_base_images(root) {
            if let Some(tag) = extract_php_docker_tag(&image) {
                detected_project = true;
                if let Some(finding) = evaluate_php_runtime(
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

        let patterns = collect_signal_patterns(Ecosystem::Php);
        let signal2 = scan_source_signals(root, PHP_EXTENSIONS, &patterns);

        let mut findings = runtime_findings;
        findings.extend(evaluate_dependency_rules(
            root,
            Ecosystem::Php,
            &dependencies,
            &signal2,
        ));
        Ok(findings)
    }
}

fn parse_composer_json(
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

    for section in ["require", "require-dev"] {
        if let Some(obj) = json.get(section).and_then(Value::as_object) {
            for (name, ver) in obj {
                let Some(ver_str) = ver.as_str() else {
                    continue;
                };
                if name.eq_ignore_ascii_case("php") {
                    if let Some(finding) = evaluate_php_runtime(
                        root,
                        &rel,
                        &format!("composer.json require.php `{ver_str}`"),
                        ver_str,
                    ) {
                        runtime_findings.push(finding);
                    }
                    continue;
                }
                if name.starts_with("ext-") || name.starts_with("lib-") {
                    continue;
                }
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

    if let Some(platform_php) = json
        .get("config")
        .and_then(|c| c.get("platform"))
        .and_then(|p| p.get("php"))
        .and_then(Value::as_str)
        && let Some(finding) = evaluate_php_runtime(
            root,
            &rel,
            &format!("composer.json config.platform.php `{platform_php}`"),
            platform_php,
        )
    {
        runtime_findings.push(finding);
    }
}

fn parse_composer_lock(root: &Path, path: &Path, deps: &mut BTreeMap<String, DetectedDependency>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<Value>(&content) else {
        return;
    };
    let rel = relative_display(root, path);

    for section in ["packages", "packages-dev"] {
        if let Some(list) = json.get(section).and_then(Value::as_array) {
            for pkg in list {
                let Some(name) = pkg.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let version = pkg
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                deps.insert(
                    name.to_ascii_lowercase(),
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
}

fn evaluate_php_runtime(
    root: &Path,
    location: &str,
    signal: &str,
    version_spec: &str,
) -> Option<Finding> {
    let ver = extract_semver_floor(version_spec)?;
    let min_pqc_php = Version::new(8, 4, 0);
    let target = root.display().to_string();

    if ver >= min_pqc_php {
        return Some(Finding {
            id: "PHP-RT-READY".to_string(),
            title: format!("Modern PHP Runtime Configured ({version_spec})"),
            ecosystem: Ecosystem::Php,
            category: FindingCategory::Runtime,
            severity: Severity::Ready,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target,
            asset: format!("php@{version_spec}"),
            algorithm: "PHP 8.4+ / ext-openssl".to_string(),
            description: format!(
                "PHP runtime `{version_spec}` is >= 8.4. Verify production builds link `ext-openssl` and `libcurl` against OpenSSL 3.5+."
            ),
            remediation: "Confirm `php -r 'echo OPENSSL_VERSION_TEXT;'` reports OpenSSL 3.5+ in production containers.".to_string(),
            replacement: None,
            evidence: vec![Evidence {
                location: location.to_string(),
                signal: signal.to_string(),
                snippet: None,
            }],
            priority_score: 0.0,
        });
    }

    let severity = if ver.major < 8 || (ver.major == 8 && ver.minor <= 1) {
        Severity::Critical
    } else {
        Severity::High
    };

    Some(Finding {
        id: "PHP-RT-001".to_string(),
        title: format!("PHP Runtime Below 8.4 — Missing OpenSSL 3.5+ PQC Readiness ({version_spec})"),
        ecosystem: Ecosystem::Php,
        category: FindingCategory::Runtime,
        severity,
        confidence: Confidence::Confirmed,
        effort: RemediationEffort::Medium,
        target,
        asset: format!("php@{version_spec}"),
        algorithm: "Pre-OpenSSL 3.5 ext-openssl / libcurl".to_string(),
        description: format!(
            "PHP runtime constraint `{version_spec}` (floor {ver}) is below PHP 8.4 and typically ships with OpenSSL 3.0/1.1 without `X25519MLKEM768` or ML-DSA support in `ext-openssl` and `ext-curl`."
        ),
        remediation: "Upgrade PHP runtime and Docker base images to PHP >= 8.4 compiled against OpenSSL 3.5+ and libcurl >= 8.12.".to_string(),
        replacement: Some("PHP >= 8.4 linked with OpenSSL 3.5+ and libcurl >= 8.12".to_string()),
        evidence: vec![Evidence {
            location: location.to_string(),
            signal: signal.to_string(),
            snippet: None,
        }],
        priority_score: 0.0,
    })
}

fn extract_php_docker_tag(image: &str) -> Option<String> {
    let lower = image.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    let (repo, tag) = base.split_once(':')?;
    if repo == "php" {
        Some(tag.to_string())
    } else {
        None
    }
}
