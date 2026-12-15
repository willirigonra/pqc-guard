use std::fs;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;

use pqc_guard::auditors::{AuditOptions, audit_repository};
use pqc_guard::cbom::render::{RenderOptions, render_report};
use pqc_guard::cbom::schema::CbomReport;
use pqc_guard::cli::{Cli, Commands};
use pqc_guard::tls::{TlsAuditOptions, audit_tls_targets};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(should_fail) => {
            if should_fail {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<bool> {
    let cli = Cli::parse();
    let mut report = CbomReport::new();

    match &cli.command {
        Commands::Tls {
            targets,
            timeout,
            skip_cert,
        } => {
            let opts = TlsAuditOptions {
                timeout: Duration::from_secs(*timeout),
                inspect_cert: !*skip_cert,
            };
            let results = audit_tls_targets(targets, &opts).await;
            for target in targets {
                report.add_target(format!("tls://{target}"));
            }
            report.extend_findings(results);
        }
        Commands::Scan { path, ecosystem } => {
            let canonical = fs::canonicalize(path).with_context(|| {
                format!("failed to resolve repository path '{}'", path.display())
            })?;
            let opts = AuditOptions::from_filters(ecosystem);
            report.add_target(canonical.display().to_string());
            let findings = audit_repository(&canonical, &opts)?;
            report.extend_findings(findings);
        }
        Commands::Audit {
            path,
            target,
            timeout,
            skip_cert,
            ecosystem,
        } => {
            if path.is_none() && target.is_empty() {
                bail!("audit requires at least one --path or --target argument");
            }
            if !target.is_empty() {
                let opts = TlsAuditOptions {
                    timeout: Duration::from_secs(*timeout),
                    inspect_cert: !*skip_cert,
                };
                let results = audit_tls_targets(target, &opts).await;
                for host in target {
                    report.add_target(format!("tls://{host}"));
                }
                report.extend_findings(results);
            }
            if let Some(repo_path) = path {
                let canonical = fs::canonicalize(repo_path).with_context(|| {
                    format!(
                        "failed to resolve repository path '{}'",
                        repo_path.display()
                    )
                })?;
                let opts = AuditOptions::from_filters(ecosystem);
                report.add_target(canonical.display().to_string());
                let findings = audit_repository(&canonical, &opts)?;
                report.extend_findings(findings);
            }
        }
    }

    report.finalize();

    let rendered = render_report(
        &report,
        cli.format,
        &RenderOptions {
            use_color: !cli.no_color && cli.output.is_none(),
        },
    )?;

    if let Some(output_path) = &cli.output {
        fs::write(output_path, rendered)
            .with_context(|| format!("failed to write report to '{}'", output_path.display()))?;
    } else {
        print!("{rendered}");
    }

    let threshold_exceeded = cli
        .fail_on
        .map(|threshold| {
            report
                .findings
                .iter()
                .any(|f| threshold.matches(f.severity))
        })
        .unwrap_or(false);

    Ok(threshold_exceeded)
}
