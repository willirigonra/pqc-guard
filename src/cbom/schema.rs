use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Severity classification aligned with PQC migration urgency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Ready,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Ready => "READY",
        }
    }

    pub fn risk_weight(self) -> f32 {
        match self {
            Self::Critical => 30.0,
            Self::High => 16.0,
            Self::Medium => 6.0,
            Self::Ready => 0.0,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Two-signal confidence level (immunological co-stimulation model).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Confidence {
    /// Confirmed via wire-level observation, deterministic runtime/version constraint,
    /// or Signal-1 (manifest) + Signal-2 (source code) co-occurrence.
    Confirmed,
    /// Manifest/lockfile presence detected without direct vulnerable invocation in scanned source.
    Heuristic,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::Confirmed => "CONFIRMED",
            Self::Heuristic => "HEURISTIC",
        }
    }

    pub fn multiplier(self) -> f32 {
        match self {
            Self::Confirmed => 1.0,
            Self::Heuristic => 0.55,
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Estimated engineering activation energy required to remediate a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RemediationEffort {
    Low,
    Medium,
    High,
}

impl RemediationEffort {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }

    pub fn effort_weight(self) -> f32 {
        match self {
            Self::Low => 1.0,
            Self::Medium => 2.0,
            Self::High => 3.5,
        }
    }
}

impl fmt::Display for RemediationEffort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    Network,
    NodeJs,
    Php,
    Python,
    Rust,
}

impl Ecosystem {
    pub fn label(self) -> &'static str {
        match self {
            Self::Network => "Network/TLS",
            Self::NodeJs => "Node.js",
            Self::Php => "PHP",
            Self::Python => "Python",
            Self::Rust => "Rust",
        }
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    TlsHandshake,
    TlsMiddlebox,
    X509Certificate,
    Runtime,
    Dependency,
    CryptographicUsage,
}

impl FindingCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::TlsHandshake => "TLS Handshake",
            Self::TlsMiddlebox => "TLS Middlebox",
            Self::X509Certificate => "X.509 Certificate",
            Self::Runtime => "Runtime",
            Self::Dependency => "Dependency",
            Self::CryptographicUsage => "Crypto Usage",
        }
    }
}

impl fmt::Display for FindingCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub location: String,
    pub signal: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub ecosystem: Ecosystem,
    pub category: FindingCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub effort: RemediationEffort,
    pub target: String,
    pub asset: String,
    pub algorithm: String,
    pub description: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    /// Risk-reduction-per-unit-effort ratio (higher means fix earlier).
    pub priority_score: f32,
}

impl Finding {
    pub fn compute_priority(&mut self) {
        if self.severity == Severity::Ready {
            self.priority_score = 0.0;
            return;
        }
        let raw = (self.severity.risk_weight() * self.confidence.multiplier())
            / self.effort.effort_weight();
        self.priority_score = (raw * 10.0).round() / 10.0;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CbomSummary {
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub ready: usize,
    pub readiness_score: u8,
    pub grade: String,
    pub posture: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbomReport {
    pub schema_version: String,
    pub tool_version: String,
    pub generated_at: DateTime<Utc>,
    pub targets: Vec<String>,
    pub summary: CbomSummary,
    pub findings: Vec<Finding>,
}

impl Default for CbomReport {
    fn default() -> Self {
        Self::new()
    }
}

impl CbomReport {
    pub fn new() -> Self {
        Self {
            schema_version: "1.0.0".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            generated_at: Utc::now(),
            targets: Vec::new(),
            summary: CbomSummary::default(),
            findings: Vec::new(),
        }
    }

    pub fn add_target(&mut self, target: impl Into<String>) {
        let target = target.into();
        if !self.targets.contains(&target) {
            self.targets.push(target);
        }
    }

    pub fn extend_findings(&mut self, findings: impl IntoIterator<Item = Finding>) {
        for mut finding in findings {
            finding.compute_priority();
            self.findings.push(finding);
        }
    }

    /// Sort findings by severity, priority score, and compute readiness metrics.
    pub fn finalize(&mut self) {
        for finding in &mut self.findings {
            finding.compute_priority();
        }

        self.findings.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| {
                    b.priority_score
                        .partial_cmp(&a.priority_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut summary = CbomSummary {
            total_findings: self.findings.len(),
            ..CbomSummary::default()
        };

        let mut entropy_penalty: f32 = 0.0;
        let mut readiness_bonus: f32 = 0.0;

        for f in &self.findings {
            match f.severity {
                Severity::Critical => {
                    summary.critical += 1;
                    entropy_penalty += f.severity.risk_weight() * f.confidence.multiplier();
                }
                Severity::High => {
                    summary.high += 1;
                    entropy_penalty += f.severity.risk_weight() * f.confidence.multiplier();
                }
                Severity::Medium => {
                    summary.medium += 1;
                    entropy_penalty += f.severity.risk_weight() * f.confidence.multiplier();
                }
                Severity::Ready => {
                    summary.ready += 1;
                    readiness_bonus += 5.0;
                }
            }
        }

        // Diminishing-return thermodynamic curve so large repos do not trivially collapse to 0
        // unless genuinely dominated by critical exposures.
        let effective_penalty = if entropy_penalty <= 0.0 {
            0.0
        } else {
            let capped_bonus = readiness_bonus.min(15.0);
            let net = (entropy_penalty - capped_bonus).max(0.0);
            100.0 * (1.0 - (-net / 65.0).exp())
        };

        let score = (100.0 - effective_penalty).clamp(0.0, 100.0).round() as u8;
        summary.readiness_score = score;

        let (grade, posture) = match score {
            90..=100 if summary.critical == 0 && summary.high == 0 => ("A", "PQC-Ready"),
            75..=100 if summary.critical == 0 => ("B", "Transitioning (Low Risk)"),
            55..=74 if summary.critical == 0 => ("C", "Transitioning (Moderate Risk)"),
            35..=54 => ("D", "Exposed (Migration Required)"),
            _ => ("F", "Critical Exposure (Immediate Action Required)"),
        };

        summary.grade = grade.to_string();
        summary.posture = posture.to_string();
        self.summary = summary;
    }
}
