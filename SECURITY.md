# Security Policy

## Supported Scope & Safety Guardrails

LACUNAX AI is designed for **authorized API & AI-agent security verification** and includes hard-coded technical safeguards:

1. **Loopback-Only Execution**: `lacunax/executor.py` enforces `urlparse(config.BASE).hostname in {"127.0.0.1", "localhost"}` and raises `PermissionError` for any remote host.
2. **Strict Route & Account Allowlist**: Only explicitly allowlisted OpenAPI paths and synthetic test account IDs (`1001`, `1002`) can be probed.
3. **Credential Redaction**: All `Authorization` headers are redacted (`Bearer ***REDACTED***`) before persisting to SQLite or exporting Markdown/JSON evidence packs.
4. **Tamper-Evident Audit Chain**: Every HTTP probe is linked via a SHA-256 hash chain (`prev_sha256` -> `sha256`) verifiable via `store.verify_chain()`.
5. **Human-in-the-Loop Remediation**: Automated code-fix diffs are generated for review; no patch is applied without explicit human approval.

## Reporting a Vulnerability

If you discover a security issue in LACUNAX AI, please report it responsibly via GitHub Security Advisories or by contacting the maintainer directly before public disclosure.
