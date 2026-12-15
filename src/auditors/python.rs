use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Result;
use semver::Version;
use serde_json::Value as JsonValue;

use crate::auditors::{
    DetectedDependency, EcosystemAuditor, collect_signal_patterns, evaluate_dependency_rules,
    extract_semver_floor, relative_display, scan_docker_base_images, scan_source_signals,
    walk_project_files,
};
use crate::cbom::schema::{
    Confidence, Ecosystem, Evidence, Finding, FindingCategory, RemediationEffort, Severity,
};

const PYTHON_EXTENSIONS: &[&str] = &["py"];

pub struct PythonAuditor;

impl EcosystemAuditor for PythonAuditor {
    fn audit(&self, root: &Path) -> Result<Vec<Finding>> {
        let mut dependencies: BTreeMap<String, DetectedDependency> = BTreeMap::new();
        let mut runtime_findings = Vec::new();
        let mut detected_project = false;

        for path in walk_project_files(root) {
            let Some(fname) = path.file_name().and_then(|f| f.to_str()) else {
                continue;
            };
            let lower = fname.to_ascii_lowercase();
            if lower == "pyproject.toml" {
                detected_project = true;
                parse_pyproject_toml(root, &path, &mut dependencies, &mut runtime_findings);
            } else if lower == "requirements.txt"
                || (lower.starts_with("requirements") && lower.ends_with(".txt"))
            {
                detected_project = true;
                parse_requirements_txt(root, &path, &mut dependencies);
            } else if lower == "poetry.lock" || lower == "uv.lock" {
                detected_project = true;
                parse_toml_lockfile(root, &path, &mut dependencies);
            } else if lower == "pipfile.lock" {
                detected_project = true;
                parse_pipfile_lock(root, &path, &mut dependencies);
            }
        }

        for (rel_path, line_no, image) in scan_docker_base_images(root) {
            if let Some(tag) = extract_python_docker_tag(&image) {
                detected_project = true;
                if let Some(finding) = evaluate_python_runtime(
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

        let patterns = collect_signal_patterns(Ecosystem::Python);
        let signal2 = scan_source_signals(root, PYTHON_EXTENSIONS, &patterns);

        let mut findings = runtime_findings;
        findings.extend(evaluate_dependency_rules(
            root,
            Ecosystem::Python,
            &dependencies,
            &signal2,
        ));
        Ok(findings)
    }
}

fn parse_pyproject_toml(
    root: &Path,
    path: &Path,
    deps: &mut BTreeMap<String, DetectedDependency>,
    runtime_findings: &mut Vec<Finding>,
) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(doc) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    let rel = relative_display(root, path);

    // PEP 621 `[project]`
    if let Some(project) = doc.get("project").and_then(toml::Value::as_table) {
        if let Some(req_py) = project.get("requires-python").and_then(toml::Value::as_str)
            && let Some(finding) = evaluate_python_runtime(
                root,
                &rel,
                &format!("pyproject.toml requires-python `{req_py}`"),
                req_py,
            )
        {
            runtime_findings.push(finding);
        }

        if let Some(dep_list) = project.get("dependencies").and_then(toml::Value::as_array) {
            for item in dep_list {
                if let Some(spec) = item.as_str() {
                    insert_pep508_dependency(spec, &rel, deps);
                }
            }
        }

        if let Some(opt_deps) = project
            .get("optional-dependencies")
            .and_then(toml::Value::as_table)
        {
            for group in opt_deps.values() {
                if let Some(items) = group.as_array() {
                    for item in items {
                        if let Some(spec) = item.as_str() {
                            insert_pep508_dependency(spec, &rel, deps);
                        }
                    }
                }
            }
        }
    }

    // Poetry `[tool.poetry.dependencies]`
    if let Some(poetry_deps) = doc
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        for (name, val) in poetry_deps {
            let ver_str = match val {
                toml::Value::String(s) => s.clone(),
                toml::Value::Table(tbl) => tbl
                    .get("version")
                    .and_then(toml::Value::as_str)
                    .unwrap_or("*")
                    .to_string(),
                _ => "*".to_string(),
            };
            if name.eq_ignore_ascii_case("python") {
                if let Some(finding) = evaluate_python_runtime(
                    root,
                    &rel,
                    &format!("pyproject.toml poetry python `{ver_str}`"),
                    &ver_str,
                ) {
                    runtime_findings.push(finding);
                }
                continue;
            }
            let normalized = normalize_python_pkg(name);
            deps.entry(normalized)
                .or_insert_with(|| DetectedDependency {
                    name: name.clone(),
                    version_spec: ver_str,
                    source_file: rel.clone(),
                    from_lockfile: false,
                });
        }
    }
}

fn parse_requirements_txt(
    root: &Path,
    path: &Path,
    deps: &mut BTreeMap<String, DetectedDependency>,
) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let rel = relative_display(root, path);

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        insert_pep508_dependency(line, &rel, deps);
    }
}

fn parse_toml_lockfile(root: &Path, path: &Path, deps: &mut BTreeMap<String, DetectedDependency>) {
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
            let key = normalize_python_pkg(name);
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

fn parse_pipfile_lock(root: &Path, path: &Path, deps: &mut BTreeMap<String, DetectedDependency>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<JsonValue>(&content) else {
        return;
    };
    let rel = relative_display(root, path);

    for section in ["default", "develop"] {
        if let Some(obj) = json.get(section).and_then(JsonValue::as_object) {
            for (name, meta) in obj {
                let version = meta
                    .get("version")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("unknown");
                let key = normalize_python_pkg(name);
                deps.insert(
                    key,
                    DetectedDependency {
                        name: name.clone(),
                        version_spec: version.to_string(),
                        source_file: rel.clone(),
                        from_lockfile: true,
                    },
                );
            }
        }
    }
}

fn insert_pep508_dependency(
    spec: &str,
    rel: &str,
    deps: &mut BTreeMap<String, DetectedDependency>,
) {
    // Strip environment markers (`; python_version < ...`)
    let clean = spec.split(';').next().unwrap_or(spec).trim();
    if clean.is_empty() {
        return;
    }

    let split_idx = clean.find(['=', '>', '<', '~', '!', '[', ' ']);
    let (raw_name, raw_ver) = match split_idx {
        Some(idx) => {
            let name = clean[..idx].trim();
            let rest = clean[idx..].trim();
            // Skip `[extra]` brackets if present
            let ver = if let Some(after_bracket) = rest.strip_prefix('[') {
                after_bracket
                    .split_once(']')
                    .map(|(_, tail)| tail.trim())
                    .unwrap_or("")
            } else {
                rest
            };
            (name, ver)
        }
        None => (clean, "*"),
    };

    if raw_name.is_empty() {
        return;
    }

    let key = normalize_python_pkg(raw_name);
    deps.entry(key).or_insert_with(|| DetectedDependency {
        name: raw_name.to_string(),
        version_spec: if raw_ver.is_empty() {
            "*".to_string()
        } else {
            raw_ver.to_string()
        },
        source_file: rel.to_string(),
        from_lockfile: false,
    });
}

fn normalize_python_pkg(name: &str) -> String {
    let lower = name.to_ascii_lowercase().replace('_', "-");
    if lower == "pycryptodomex" {
        "pycryptodome".to_string()
    } else {
        lower
    }
}

fn evaluate_python_runtime(
    root: &Path,
    location: &str,
    signal: &str,
    version_spec: &str,
) -> Option<Finding> {
    let ver = extract_semver_floor(version_spec)?;
    let min_pqc_py = Version::new(3, 13, 0);
    let target = root.display().to_string();

    if ver >= min_pqc_py {
        return Some(Finding {
            id: "PY-RT-READY".to_string(),
            title: format!("Modern Python Runtime Configured ({version_spec})"),
            ecosystem: Ecosystem::Python,
            category: FindingCategory::Runtime,
            severity: Severity::Ready,
            confidence: Confidence::Confirmed,
            effort: RemediationEffort::Low,
            target,
            asset: format!("python@{version_spec}"),
            algorithm: "Python 3.13+ / OpenSSL 3.5+ compatible".to_string(),
            description: format!(
                "Python runtime `{version_spec}` is >= 3.13. Verify `ssl.OPENSSL_VERSION` reports OpenSSL 3.5+ in production images."
            ),
            remediation: "Ensure official Python 3.13+/3.14+ images or base OS packages link against OpenSSL 3.5+.".to_string(),
            replacement: None,
            evidence: vec![Evidence {
                location: location.to_string(),
                signal: signal.to_string(),
                snippet: None,
            }],
            priority_score: 0.0,
        });
    }

    let severity = if ver.major < 3 || (ver.major == 3 && ver.minor <= 10) {
        Severity::Critical
    } else {
        Severity::Medium
    };

    Some(Finding {
        id: "PY-RT-001".to_string(),
        title: format!("Python Runtime Below 3.13 — Verify OpenSSL 3.5+ Linkage ({version_spec})"),
        ecosystem: Ecosystem::Python,
        category: FindingCategory::Runtime,
        severity,
        confidence: Confidence::Confirmed,
        effort: RemediationEffort::Medium,
        target,
        asset: format!("python@{version_spec}"),
        algorithm: "Pre-OpenSSL 3.5 stdlib ssl".to_string(),
        description: format!(
            "Python runtime constraint `{version_spec}` (floor {ver}) typically ships against OpenSSL 3.0/1.1 without native `X25519MLKEM768` TLS 1.3 support."
        ),
        remediation: "Upgrade Python runtime and base images to Python >= 3.13 linked with OpenSSL 3.5+, and upgrade `cryptography` >= 45.0.".to_string(),
        replacement: Some("Python >= 3.13 (OpenSSL 3.5+) + cryptography >= 45.0".to_string()),
        evidence: vec![Evidence {
            location: location.to_string(),
            signal: signal.to_string(),
            snippet: None,
        }],
        priority_score: 0.0,
    })
}

fn extract_python_docker_tag(image: &str) -> Option<String> {
    let lower = image.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    let (repo, tag) = base.split_once(':')?;
    if repo == "python" {
        Some(tag.to_string())
    } else {
        None
    }
}
