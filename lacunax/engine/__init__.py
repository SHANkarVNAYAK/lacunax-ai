"""Target-agnostic, authorization-gated real-world API & AI-Agent security scanner engine."""
from __future__ import annotations

from lacunax.engine.auth_audit import audit_jwt_token, forge_alg_none_jwt
from lacunax.engine.poc_export import (
    diff_scans,
    export_markdown_report,
    export_pytest_suite,
    export_sarif_v2,
    finding_to_curl,
    finding_to_pytest,
)
from lacunax.engine.scanner import ScanConfig, ScanReport, run_real_scan
from lacunax.engine.scope import ScopePolicy, redact_secret_text, redact_headers
from lacunax.engine.spec_parser import APISpec, EndpointSpec, discover_live_spec, parse_spec_bytes, parse_curl

__all__ = [
    "APISpec",
    "EndpointSpec",
    "ScanConfig",
    "ScanReport",
    "ScopePolicy",
    "audit_jwt_token",
    "diff_scans",
    "discover_live_spec",
    "export_markdown_report",
    "export_pytest_suite",
    "export_sarif_v2",
    "finding_to_curl",
    "finding_to_pytest",
    "forge_alg_none_jwt",
    "parse_curl",
    "parse_spec_bytes",
    "redact_headers",
    "redact_secret_text",
    "run_real_scan",
]
