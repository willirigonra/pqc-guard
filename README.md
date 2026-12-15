# PQC-Guard

[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange.svg)](https://www.rust-lang.org/)
[![CI](https://github.com/willirigonra/pqc-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/willirigonra/pqc-guard/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**PQC-Guard** is a fast, zero-runtime-dependency CLI written in Rust for auditing **Post-Quantum Cryptography (PQC)** readiness across live TLS infrastructure and polyglot codebases (`Node.js`, `PHP`, `Python`, `Rust`). It generates an executive **Cryptographic Bill of Materials (CBOM)** with a risk-vs-effort remediation roadmap.

---

## The Migration Clock Is Already Running: Why Audit Now?

Post-Quantum Cryptography is no longer a future research topic—it is an active production engineering transition:

1. **Harvest-Now, Decrypt-Later (HNDL) Is Happening Today:** Any financial, healthcare, legal, or proprietary traffic with a 5–15 year confidentiality horizon is already at risk if your TLS 1.3 endpoints negotiate classical-only key exchange (`X25519` or `P-256`).
2. **256-bit ECC & Classical X.509 Deprecation Pressure:** With NIST **FIPS 203 (`ML-KEM`)** and **FIPS 204 (`ML-DSA`)** standardized—and growing AI-assisted cryptanalytic pressure on 256-bit elliptic curves (`P-256`, `X25519`, `secp256k1`)—major browsers, cloud edges, and OS trust stores are accelerating hybrid key exchange adoption and shortening classical certificate lifetimes.
3. **The Hidden Failure Mode — Middleboxes & WAFs Breaking PQC Traffic:** A hybrid `X25519MLKEM768` (`0x11ec`) TLS `ClientHello` is **~1.5 KB** (5× larger than a classical handshake, spanning multiple TCP packets). Legacy WAFs, DPI firewalls, and load balancers routinely reset or silently drop these connections—breaking real users when browsers enable PQC by default.
4. **Silent Runtime & Dependency Debt:** Even when your public CDN (`www.`) supports `X25519MLKEM768`, internal APIs (`api.`, `auth.`), containers running `Node.js < 22.20`, `PHP < 8.4`, Python `cryptography < 45`, `rustls` pinned to `ring`, and hardcoded `ES256`/`RS256` JWT signers remain exposed.

---

## What Makes PQC-Guard Different?

Unlike naive `openssl s_client` wrappers or noisy `grep` scanners, PQC-Guard combines three core engines in a single binary:

1. **3-Point Differential Wire-Level TLS 1.3 Probing (`src/tls/probe.rs`):**
   Sends three controlled raw TLS `ClientHello` frames per host:
   - **Classical Baseline (~220 B):** `X25519` + `secp256r1`
   - **Hybrid PQC (~1.5 KB):** FIPS 203 modulus-valid `X25519MLKEM768` (`0x11ec`) + classical fallback
   - **Size-Matched Padded Classical (~1.5 KB):** Classical groups padded via TLS extension `0x0015` to the exact byte length of the Hybrid PQC frame

   Cross-referencing the three responses mathematically distinguishes **PQC-Ready** endpoints from **Classical-Only TLS 1.3**, **Legacy TLS 1.2**, and **Middlebox / WAF / MTU fragmentation blocking**.

2. **Two-Signal Static Auditing (`src/auditors/`):**
   Eliminates critical false positives by correlating:
   - **Signal 1 (Manifests, Lockfiles & Containers):** `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `.nvmrc`, `composer.json`, `composer.lock`, `pyproject.toml`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.toml`, `Cargo.lock`, and `Dockerfile`.
   - **Signal 2 (Source-Code Co-Stimulation):** Linear-time $O(n)$ Aho-Corasick + Rayon parallel scanning across source files for concrete classical primitives (`ES256`, `RS256`, `SECP256R1`, `p256::ecdsa`, etc.).

   Packages present without direct vulnerable invocations in source are tagged `HEURISTIC` instead of inflating critical alerts; confirmed usages cite exact `file:line` evidence and target replacements.

3. **Executive CBOM, Risk-vs-Effort Prioritization & Native SARIF (`src/cbom/`):**
   Computes a **PQC Readiness Score (0–100)**, assigns a letter grade (`A`–`F`), and ranks every finding by risk reduction per engineering effort in **Terminal**, **JSON**, **Executive Markdown**, and **OASIS SARIF v2.1.0** (for native GitHub Code Scanning PR annotations).

---

## Installation

### Prebuilt Binaries (Linux, macOS, Windows)
Download the latest release archive for your platform from the [GitHub Releases](https://github.com/willirigonra/pqc-guard/releases) page and verify integrity against `SHA256SUMS.txt`.

### Build from Source
```bash
git clone https://github.com/willirigonra/pqc-guard.git
cd pqc-guard
cargo build --release
./target/release/pqc-guard --help
```

No system OpenSSL installation is required at runtime.

---

## Usage

### 1. Audit live TLS endpoints (Hybrid PQC + Middlebox + X.509)
```bash
# Terminal output
pqc-guard tls cloudflare.com api.example.com:8443

# Executive Markdown report saved to disk
pqc-guard tls example.com --format markdown --output pqc-tls-report.md
```

### 2. Scan a local repository (Node.js, PHP, Python, Rust)
```bash
# Auto-detect all ecosystems
pqc-guard scan /path/to/repo

# Filter ecosystems and export structured JSON CBOM
pqc-guard scan /path/to/repo --ecosystem node --ecosystem python --format json --output cbom.json
```

### 3. Unified Infrastructure + Repository Audit
```bash
pqc-guard audit \
  --target api.example.com \
  --target www.example.com \
  --path /path/to/monorepo \
  --format markdown \
  --output executive-cbom.md
```

### 4. CI/CD Gate Enforcement & GitHub Code Scanning (SARIF v2.1.0)
Return exit code `2` when any finding meets or exceeds a severity threshold (`critical`, `high`, or `medium`), or export **SARIF v2.1.0** directly into GitHub Security alerts:
```bash
# Strict CI gate
pqc-guard scan . --fail-on critical --no-color

# Export SARIF v2.1.0 for GitHub Code Scanning / GitLab SAST / VS Code
pqc-guard scan . --format sarif --output pqc-results.sarif
```

Example GitHub Actions step to annotate Pull Requests natively:
```yaml
- name: Run PQC-Guard SARIF Audit
  run: pqc-guard scan . --format sarif --output pqc-results.sarif

- name: Upload PQC Findings to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: pqc-results.sarif
```

---

## Understanding the Output (Sample & Field Guide)

Full example reports are included in [`examples/`](examples/):
- [`examples/sample-terminal-output.txt`](examples/sample-terminal-output.txt) — Annotated terminal report
- [`examples/sample-cbom.json`](examples/sample-cbom.json) — Machine-readable CBOM JSON
- [`examples/sample-executive-report.md`](examples/sample-executive-report.md) — Stakeholder-ready Markdown report
- [`examples/sample-cbom.sarif`](examples/sample-cbom.sarif) — OASIS SARIF v2.1.0 for GitHub Code Scanning / GitLab SAST / VS Code

### Example Terminal Output
```text
PQC-GUARD v0.1.0 — Cryptographic Bill of Materials (CBOM)
===========================================================
Generated : 2026-12-15 02:45:00 UTC
Targets   : tls://api.acme-fintech.example, /workspace/acme-payments-api
Readiness : 38/100 (Grade D) — Exposed (Migration Required)
Findings  : 6 total | 1 CRITICAL | 3 HIGH | 1 MEDIUM | 1 READY

[  HIGH  ] [TLS-KEX-001] TLS 1.3 Endpoint Lacks Post-Quantum Hybrid Key Exchange (Network/TLS | CONFIRMED | effort: LOW | priority: 16.0)
  Asset      : api.acme-fintech.example:443
  Algorithm  : X25519 (0x001d) / TLS_AES_256_GCM_SHA384 (0x1302)
  Remediation: Upgrade TLS terminator to OpenSSL 3.5+ (or BoringSSL/AWS-LC) and enable `X25519MLKEM768`...
  Replace w/ : X25519MLKEM768 (0x11ec) via OpenSSL 3.5+ / BoringSSL / AWS-LC
  Evidence   : tls://api.acme-fintech.example:443 — Classical ClientHello (226 B) | `ServerHello(ver=0x0304, suite=0x1302, group=0x001d)`
  Evidence   : tls://api.acme-fintech.example:443 — Hybrid PQC ClientHello (1446 B) | `ServerHello(ver=0x0304, suite=0x1302, group=0x001d)`
  Evidence   : tls://api.acme-fintech.example:443 — Padded Classical ClientHello (1446 B) | `ServerHello(ver=0x0304, suite=0x1302, group=0x001d)`

[  HIGH  ] [NODE-DEP-001] Confirmed Classical Cryptography Usage via `jsonwebtoken` (Node.js | CONFIRMED | effort: MEDIUM | priority: 8.0)
  Asset      : jsonwebtoken@^9.0.2
  Algorithm  : JWT (ES256 / RS256)
  Replace w/ : jose >= 6.0 (with crypto-agile key rotation) or @noble/post-quantum for ML-DSA signatures
  Evidence   : package.json — Signal-1 manifest `jsonwebtoken` (^9.0.2)
  Evidence   : src/auth/jwt.ts:14 — Signal-2 source match `ES256` | `return jwt.sign(payload, privateKey, { algorithm: "ES256", expiresIn: "24h" });`
```

### How to Read Every Field

| Field | Meaning |
| :--- | :--- |
| **Readiness Score (`0–100`) & Grade (`A–F`)** | Overall PQC posture combining confirmed exposure penalties with `READY` bonuses (TLS `X25519MLKEM768`, PQC crates/runtimes). |
| **Severity (`CRITICAL`, `HIGH`, `MEDIUM`, `READY`)** | Migration urgency. `CRITICAL` covers legacy TLS 1.2, expired/weak certificates, EOL runtimes, and confirmed vulnerable 256-bit ECC/RSA call sites. `READY` confirms active PQC controls. |
| **Confidence (`CONFIRMED` vs `HEURISTIC`)** | `CONFIRMED` means wire-level proof, deterministic runtime/version floor, or **Signal-1 + Signal-2** match in source code. `HEURISTIC` means a library exists in manifests/lockfiles with no direct vulnerable call site found in scanned source. |
| **Effort (`LOW`, `MEDIUM`, `HIGH`)** | Engineering effort required (`LOW`: proxy config/minor bump, `MEDIUM`: runtime/library upgrade, `HIGH`: cryptographic refactor). |
| **Priority Score** | `(Risk Weight × Confidence) / Effort Weight`. Higher numbers indicate quick wins that eliminate maximum risk first. |
| **3-Probe TLS Evidence** | Look at `group=` across the three probes: `0x11ec` = **X25519MLKEM768 (PQC Active)**, `0x001d` = **X25519 (Classical)**, `0x0017` = **P-256 (Classical)**. If Probe 1 succeeds while Probes 2 and 3 both time out or reset, a **Middlebox/WAF** is blocking ~1.5 KB frames (`TLS-MID-001`). |

---

## Architecture

```text
pqc-guard/
├── Cargo.toml
├── README.md
├── .github/workflows/
│   ├── ci.yml                  # Cross-platform fmt, clippy & test matrix
│   └── release.yml             # Automated Linux/macOS/Windows release binaries
├── examples/
│   ├── sample-terminal-output.txt
│   ├── sample-cbom.json
│   ├── sample-cbom.sarif
│   └── sample-executive-report.md
├── src/
│   ├── main.rs                 # CLI entrypoint & orchestration
│   ├── lib.rs                  # Library interface
│   ├── cli.rs                  # Clap subcommands & flags
│   ├── tls/
│   │   ├── mod.rs              # Concurrent TLS audit -> CBOM findings
│   │   ├── probe.rs            # Wire-level 3-point differential TLS 1.3 probe
│   │   └── cert.rs             # Passive rustls X.509 capture & x509-parser analysis
│   ├── auditors/
│   │   ├── mod.rs              # EcosystemAuditor trait, Signal-2 Aho-Corasick engine, Dockerfile parser
│   │   ├── node.rs             # Node.js runtime & dependency auditor
│   │   ├── php.rs              # PHP runtime & Composer auditor
│   │   ├── python.rs           # Python runtime, PEP 621/requirements/lockfile auditor
│   │   └── rust.rs             # Cargo.toml / Cargo.lock & rustls provider auditor
│   ├── cbom/
│   │   ├── mod.rs
│   │   ├── schema.rs           # CBOM model, severities, confidence & readiness score
│   │   └── render.rs           # Terminal, JSON, Executive Markdown & SARIF v2.1.0 exporters
│   └── rules/
│       └── signatures.rs       # Declarative PQC ruleset & exact replacement guidance
└── tests/
    └── integration_tests.rs    # Mock TLS server & multi-ecosystem integration suite
```

---

## Verification & Development

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test
```

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
