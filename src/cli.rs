use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::cbom::schema::Severity;

/// Post-Quantum Cryptography (PQC) network & repository auditor with CBOM generation.
#[derive(Debug, Parser)]
#[command(
    name = "pqc-guard",
    version,
    about = "Audit TLS endpoints and code repositories for Post-Quantum Cryptography (PQC) readiness",
    long_about = "PQC-Guard performs wire-level differential TLS 1.3 probing (X25519MLKEM768 + middlebox tolerance), X.509 certificate inspection, and two-signal static repository auditing for Node.js, PHP, Python, and Rust, generating an actionable Cryptographic Bill of Materials (CBOM)."
)]
pub struct Cli {
    /// Output format for the generated CBOM report.
    #[arg(long, short = 'f', value_enum, default_value_t = OutputFormat::Terminal, global = true)]
    pub format: OutputFormat,

    /// Optional file path to write the report instead of stdout.
    #[arg(long, short = 'o', global = true)]
    pub output: Option<PathBuf>,

    /// Fail with a non-zero exit code if any finding meets or exceeds this severity (useful for CI/CD).
    #[arg(long, value_enum, global = true)]
    pub fail_on: Option<FailThreshold>,

    /// Disable ANSI colors in terminal output.
    #[arg(long, global = true)]
    pub no_color: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Probe one or more TLS endpoints for X25519MLKEM768 support, middlebox intolerance, and X.509 certificates.
    Tls {
        /// Target hosts in `host` or `host:port` format (default port: 443).
        #[arg(required = true)]
        targets: Vec<String>,

        /// Network timeout per probe in seconds.
        #[arg(long, default_value_t = 8)]
        timeout: u64,

        /// Skip X.509 certificate chain inspection (run only wire-level TLS handshake probes).
        #[arg(long)]
        skip_cert: bool,
    },

    /// Scan a local code repository for PQC cryptographic readiness across Node.js, PHP, Python, and Rust.
    Scan {
        /// Root directory of the repository to audit.
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Restrict auditing to specific ecosystems (defaults to auto-detecting all).
        #[arg(long, value_enum)]
        ecosystem: Vec<EcosystemFilter>,
    },

    /// Run a combined infrastructure (TLS) and repository audit into a single unified CBOM report.
    Audit {
        /// Optional repository path to scan.
        #[arg(long, short = 'p')]
        path: Option<PathBuf>,

        /// Optional TLS targets (`host` or `host:port`) to probe.
        #[arg(long, short = 't')]
        target: Vec<String>,

        /// Network timeout per TLS probe in seconds.
        #[arg(long, default_value_t = 8)]
        timeout: u64,

        /// Skip X.509 certificate inspection on TLS targets.
        #[arg(long)]
        skip_cert: bool,

        /// Restrict repository auditing to specific ecosystems.
        #[arg(long, value_enum)]
        ecosystem: Vec<EcosystemFilter>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Terminal,
    Json,
    Markdown,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EcosystemFilter {
    Node,
    Php,
    Python,
    Rust,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailThreshold {
    Critical,
    High,
    Medium,
}

impl FailThreshold {
    pub fn matches(self, severity: Severity) -> bool {
        match self {
            Self::Critical => matches!(severity, Severity::Critical),
            Self::High => matches!(severity, Severity::Critical | Severity::High),
            Self::Medium => {
                matches!(
                    severity,
                    Severity::Critical | Severity::High | Severity::Medium
                )
            }
        }
    }
}
