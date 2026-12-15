pub mod node;
pub mod php;
pub mod python;
pub mod rust;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use aho_corasick::AhoCorasick;
use anyhow::Result;
use rayon::prelude::*;
use semver::Version;
use walkdir::{DirEntry, WalkDir};

use crate::cbom::schema::{
    Confidence, Ecosystem, Evidence, Finding, FindingCategory, RemediationEffort, Severity,
};
use crate::cli::EcosystemFilter;
use crate::rules::signatures::{PackageRule, ready_packages_for_ecosystem, rules_for_ecosystem};

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "vendor",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".idea",
    ".vscode",
];

const MAX_SOURCE_FILE_BYTES: u64 = 1024 * 1024;
const MAX_EVIDENCE_PER_PATTERN: usize = 5;

#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub node: bool,
    pub php: bool,
    pub python: bool,
    pub rust: bool,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            node: true,
            php: true,
            python: true,
            rust: true,
        }
    }
}

impl AuditOptions {
    pub fn from_filters(filters: &[EcosystemFilter]) -> Self {
        if filters.is_empty() {
            return Self::default();
        }
        Self {
            node: filters.contains(&EcosystemFilter::Node),
            php: filters.contains(&EcosystemFilter::Php),
            python: filters.contains(&EcosystemFilter::Python),
            rust: filters.contains(&EcosystemFilter::Rust),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DetectedDependency {
    pub name: String,
    pub version_spec: String,
    pub source_file: String,
    pub from_lockfile: bool,
}

pub trait EcosystemAuditor {
    fn audit(&self, root: &Path) -> Result<Vec<Finding>>;
}

/// Run all enabled static ecosystem auditors over `root`.
pub fn audit_repository(root: &Path, opts: &AuditOptions) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();

    if opts.node {
        findings.extend(node::NodeAuditor.audit(root)?);
    }
    if opts.php {
        findings.extend(php::PhpAuditor.audit(root)?);
    }
    if opts.python {
        findings.extend(python::PythonAuditor.audit(root)?);
    }
    if opts.rust {
        findings.extend(rust::RustAuditor.audit(root)?);
    }

    Ok(findings)
}

/// Signal-2 source-code scanner powered by Aho-Corasick + Rayon.
pub fn scan_source_signals(
    root: &Path,
    extensions: &[&str],
    patterns: &[&str],
) -> BTreeMap<String, Vec<Evidence>> {
    if patterns.is_empty() {
        return BTreeMap::new();
    }

    let unique_patterns: Vec<String> = patterns
        .iter()
        .map(|s| (*s).to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let Ok(ac) = AhoCorasick::new(&unique_patterns) else {
        return BTreeMap::new();
    };

    let files: Vec<PathBuf> = walk_project_files(root)
        .into_iter()
        .filter(|path| {
            path.extension()
                .and_then(|e| e.to_str())
                .map(|ext| {
                    extensions
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(ext))
                })
                .unwrap_or(false)
        })
        .collect();

    let per_file: Vec<Vec<(String, Evidence)>> = files
        .par_iter()
        .filter_map(|path| {
            let meta = fs::metadata(path).ok()?;
            if meta.len() > MAX_SOURCE_FILE_BYTES {
                return None;
            }
            let content = fs::read_to_string(path).ok()?;
            let rel_path = relative_display(root, path);

            let mut hits = Vec::new();
            for (idx, line) in content.lines().enumerate() {
                let mut matched_in_line = BTreeSet::new();
                for mat in ac.find_iter(line) {
                    let pat_idx = mat.pattern().as_usize();
                    if matched_in_line.insert(pat_idx) {
                        let pattern = unique_patterns[pat_idx].clone();
                        let trimmed = line.trim();
                        let snippet = if trimmed.len() > 120 {
                            format!("{}...", &trimmed[..120])
                        } else {
                            trimmed.to_string()
                        };
                        hits.push((
                            pattern.clone(),
                            Evidence {
                                location: format!("{rel_path}:{}", idx + 1),
                                signal: format!("Signal-2 source match `{pattern}`"),
                                snippet: Some(snippet),
                            },
                        ));
                    }
                }
            }
            Some(hits)
        })
        .collect();

    let mut index: BTreeMap<String, Vec<Evidence>> = BTreeMap::new();
    for file_hits in per_file {
        for (pattern, evidence) in file_hits {
            let entry = index.entry(pattern).or_default();
            if entry.len() < MAX_EVIDENCE_PER_PATTERN {
                entry.push(evidence);
            }
        }
    }
    index
}

/// Evaluate Signal-1 dependencies against Signal-2 source matches for an ecosystem.
pub fn evaluate_dependency_rules(
    root: &Path,
    ecosystem: Ecosystem,
    dependencies: &BTreeMap<String, DetectedDependency>,
    signal2_index: &BTreeMap<String, Vec<Evidence>>,
) -> Vec<Finding> {
    let target = root.display().to_string();
    let mut findings = Vec::new();

    for rule in rules_for_ecosystem(ecosystem) {
        let Some(dep) = dependencies.get(rule.package) else {
            continue;
        };

        if let Some(finding) = evaluate_single_rule(&target, dep, rule, signal2_index) {
            findings.push(finding);
        }
    }

    for ready in ready_packages_for_ecosystem(ecosystem) {
        if let Some(dep) = dependencies.get(ready.package) {
            findings.push(Finding {
                id: ready.id.to_string(),
                title: format!("PQC-Capable Package Detected: {}", dep.name),
                ecosystem,
                category: FindingCategory::Dependency,
                severity: Severity::Ready,
                confidence: Confidence::Confirmed,
                effort: RemediationEffort::Low,
                target: target.clone(),
                asset: format!("{}@{}", dep.name, dep.version_spec),
                algorithm: ready.algorithm_family.to_string(),
                description: ready.description.to_string(),
                remediation: "Keep this PQC library up to date with finalized NIST FIPS 203/204/205 parameters.".to_string(),
                replacement: None,
                evidence: vec![Evidence {
                    location: dep.source_file.clone(),
                    signal: format!("Manifest/lockfile declaration `{}` = `{}`", dep.name, dep.version_spec),
                    snippet: None,
                }],
                priority_score: 0.0,
            });
        }
    }

    findings
}

fn evaluate_single_rule(
    target: &str,
    dep: &DetectedDependency,
    rule: &PackageRule,
    signal2_index: &BTreeMap<String, Vec<Evidence>>,
) -> Option<Finding> {
    let mut evidence = vec![Evidence {
        location: dep.source_file.clone(),
        signal: format!(
            "Signal-1 {} `{}` ({})",
            if dep.from_lockfile {
                "lockfile"
            } else {
                "manifest"
            },
            dep.name,
            dep.version_spec
        ),
        snippet: None,
    }];

    // Collect Signal-2 source matches relevant to this rule.
    let mut code_hits = Vec::new();
    for &sig in rule.code_signals {
        if let Some(matches) = signal2_index.get(sig) {
            for ev in matches {
                if code_hits.len() < MAX_EVIDENCE_PER_PATTERN
                    && !code_hits
                        .iter()
                        .any(|existing: &Evidence| existing.location == ev.location)
                {
                    code_hits.push(ev.clone());
                }
            }
        }
    }

    // Check if version satisfies an in-place safe minimum version.
    let parsed_ver = extract_semver_floor(&dep.version_spec);
    if let (Some(min_safe_str), Some(current_ver)) = (rule.min_safe_version, &parsed_ver)
        && let Ok(min_safe) = Version::parse(min_safe_str)
    {
        if current_ver >= &min_safe {
            // Safe library version installed; only emit finding if classical 256-bit usage is confirmed in source.
            if code_hits.is_empty() {
                return Some(Finding {
                    id: format!("{}-READY", rule.id),
                    title: format!("PQC-Capable Version Installed: {}", dep.name),
                    ecosystem: rule.ecosystem,
                    category: FindingCategory::Dependency,
                    severity: Severity::Ready,
                    confidence: Confidence::Confirmed,
                    effort: RemediationEffort::Low,
                    target: target.to_string(),
                    asset: format!("{}@{}", dep.name, dep.version_spec),
                    algorithm: rule.algorithm_family.to_string(),
                    description: format!(
                        "`{}` ({}) meets or exceeds the PQC-capable baseline (>= {}).",
                        dep.name, dep.version_spec, min_safe_str
                    ),
                    remediation: "Verify runtime environment links against OpenSSL 3.5+ / PQC provider in production.".to_string(),
                    replacement: None,
                    evidence,
                    priority_score: 0.0,
                });
            }
        } else {
            // Version is deterministically below safe floor -> Confirmed finding even without Signal-2.
            let has_code_evidence = !code_hits.is_empty();
            evidence.extend(code_hits);
            return Some(Finding {
                id: rule.id.to_string(),
                title: format!(
                    "Outdated Cryptographic Dependency: {} ({} < {})",
                    dep.name, dep.version_spec, min_safe_str
                ),
                ecosystem: rule.ecosystem,
                category: if has_code_evidence {
                    FindingCategory::CryptographicUsage
                } else {
                    FindingCategory::Dependency
                },
                severity: if has_code_evidence {
                    rule.confirmed_severity
                } else {
                    rule.signal1_severity.min(Severity::High)
                },
                confidence: Confidence::Confirmed,
                effort: rule.effort,
                target: target.to_string(),
                asset: format!("{}@{}", dep.name, dep.version_spec),
                algorithm: rule.algorithm_family.to_string(),
                description: format!(
                    "{} Detected version `{}` is below the PQC-capable floor `{}`.",
                    rule.description, dep.version_spec, min_safe_str
                ),
                remediation: rule.remediation.to_string(),
                replacement: Some(rule.replacement.to_string()),
                evidence,
                priority_score: 0.0,
            });
        }
    }

    let has_signal2 = !code_hits.is_empty();
    evidence.extend(code_hits);

    let (severity, confidence, category, desc_suffix) = if has_signal2 {
        (
            rule.confirmed_severity,
            Confidence::Confirmed,
            FindingCategory::CryptographicUsage,
            " Direct cryptographic usage confirmed in source files (Signal-1 + Signal-2).",
        )
    } else {
        (
            rule.signal1_severity,
            Confidence::Heuristic,
            FindingCategory::Dependency,
            " Detected in manifest/lockfile without direct classical algorithm call sites in scanned source (Signal-1 only; verify transitive or runtime usage).",
        )
    };

    Some(Finding {
        id: rule.id.to_string(),
        title: if has_signal2 {
            format!("Confirmed Classical Cryptography Usage via `{}`", dep.name)
        } else {
            format!("Classical Cryptographic Dependency Present: `{}`", dep.name)
        },
        ecosystem: rule.ecosystem,
        category,
        severity,
        confidence,
        effort: rule.effort,
        target: target.to_string(),
        asset: format!("{}@{}", dep.name, dep.version_spec),
        algorithm: rule.algorithm_family.to_string(),
        description: format!("{}{desc_suffix}", rule.description),
        remediation: rule.remediation.to_string(),
        replacement: Some(rule.replacement.to_string()),
        evidence,
        priority_score: 0.0,
    })
}

pub fn collect_signal_patterns(ecosystem: Ecosystem) -> Vec<&'static str> {
    rules_for_ecosystem(ecosystem)
        .iter()
        .flat_map(|r| r.code_signals.iter().copied())
        .collect()
}

pub fn walk_project_files(root: &Path) -> Vec<PathBuf> {
    WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| !is_ignored_dir(entry))
        .filter_map(|res| res.ok())
        .filter(|entry| entry.file_type().is_file())
        .map(|entry| entry.into_path())
        .collect()
}

fn is_ignored_dir(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    entry
        .file_name()
        .to_str()
        .map(|name| IGNORED_DIRS.contains(&name))
        .unwrap_or(false)
}

pub fn relative_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

/// Find `FROM <image>` declarations in Dockerfiles / Containerfiles under `root`.
pub fn scan_docker_base_images(root: &Path) -> Vec<(String, usize, String)> {
    let mut results = Vec::new();

    for path in walk_project_files(root) {
        let Some(fname) = path.file_name().and_then(|f| f.to_str()) else {
            continue;
        };
        let lower = fname.to_ascii_lowercase();
        let is_dockerfile = lower == "dockerfile"
            || lower.starts_with("dockerfile.")
            || lower.ends_with(".dockerfile")
            || lower == "containerfile";

        if !is_dockerfile {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let rel = relative_display(root, &path);

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(keyword) = parts.next() else {
                continue;
            };
            if !keyword.eq_ignore_ascii_case("FROM") {
                continue;
            }
            // Skip optional flags like `--platform=linux/amd64`
            let image = parts.find(|token| !token.starts_with("--"));
            if let Some(img) = image {
                results.push((rel.clone(), idx + 1, img.to_string()));
            }
        }
    }

    results
}

/// Extract the lowest concrete semantic version referenced by a constraint string
/// such as `>=20.11.0`, `^8.2`, `~22.20`, `v18.19.1`, `==42.0.5`, `node:20-alpine`.
pub fn extract_semver_floor(spec: &str) -> Option<Version> {
    let mut candidates = Vec::new();
    let bytes = spec.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let token = &spec[start..i].trim_matches('.');
            if let Some(ver) = parse_lenient_semver(token) {
                candidates.push(ver);
            }
        } else {
            i += 1;
        }
    }

    candidates.into_iter().min()
}

fn parse_lenient_semver(token: &str) -> Option<Version> {
    let parts: Vec<&str> = token.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let major: u64 = parts[0].parse().ok()?;
    let minor: u64 = parts.get(1).and_then(|p| p.parse().ok()).unwrap_or(0);
    let patch: u64 = parts.get(2).and_then(|p| p.parse().ok()).unwrap_or(0);
    Some(Version::new(major, minor, patch))
}
