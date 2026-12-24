"""Fail-closed authorization scope policy, rate guardrails, and secret redaction."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

DEFAULT_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})

_SENSITIVE_HEADER_KEYS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "api-key",
})

_SECRET_TEXT_RE = re.compile(
    r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*|"
    r'("(?:password|passwd|secret|api_key|access_token|refresh_token|client_secret)"\s*:\s*")[^"]+(")'
)


def _host_port(url: str) -> tuple[str, int | None]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return host, parsed.port


def redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        if k.lower() in _SENSITIVE_HEADER_KEYS:
            if k.lower() == "authorization" and str(v).lower().startswith("bearer "):
                out[k] = "Bearer ***REDACTED***"
            elif k.lower() == "authorization" and str(v).lower().startswith("basic "):
                out[k] = "Basic ***REDACTED***"
            else:
                out[k] = "***REDACTED***"
        else:
            out[k] = v
    return out


def redact_secret_text(text: str, extra_secrets: list[str] | None = None) -> str:
    """Remove tokens, passwords, and caller-provided secrets from stored evidence/PoCs."""
    cleaned = text or ""
    for sec in extra_secrets or []:
        if sec and len(sec) >= 4:
            cleaned = cleaned.replace(sec, "***REDACTED***")

    def _repl(m: re.Match[str]) -> str:
        if m.group(1):
            return f"{m.group(1)}***REDACTED***"
        return f"{m.group(2)}***REDACTED***{m.group(3)}"

    return _SECRET_TEXT_RE.sub(_repl, cleaned)


@dataclass
class ScopePolicy:
    """Strict opt-in authorization policy governing every outbound probe."""

    allowed_hosts: set[str] = field(default_factory=set)
    authorization_confirmed: bool = False
    allow_state_change: bool = False
    allow_race_probes: bool = False
    max_requests: int = 250
    timeout_sec: float = 5.0
    delay_ms: int = 0

    def check_url(self, target_url: str) -> None:
        """Fail closed unless URL is loopback or explicitly allowlisted + authorized."""
        parsed = urlparse(target_url)
        if parsed.scheme not in ("http", "https"):
            raise PermissionError(f"Unsupported scheme '{parsed.scheme}'. Only http/https allowed.")
        host, port = _host_port(target_url)
        if not host:
            raise PermissionError(f"Invalid target URL (missing host): {target_url}")

        if host in DEFAULT_LOOPBACK_HOSTS:
            return

        normalized_allowed = {h.strip().lower() for h in self.allowed_hosts if h.strip()}
        host_with_port = f"{host}:{port}" if port else host
        in_allowlist = host in normalized_allowed or host_with_port in normalized_allowed
        if not in_allowlist:
            raise PermissionError(
                f"Target host '{host_with_port}' is blocked by scope policy. "
                "Add it to allowed_hosts and confirm written authorization before scanning non-loopback targets."
            )
        if not self.authorization_confirmed:
            raise PermissionError(
                f"Non-loopback target '{host_with_port}' requires explicit authorization_confirmed=True."
            )

    def check_method(self, method: str) -> None:
        m = method.upper()
        if m not in {"GET", "HEAD", "OPTIONS"} and not self.allow_state_change:
            raise PermissionError(
                f"State-changing method {m} blocked by Safe Mode. Enable allow_state_change=True only on authorized staging/lab targets."
            )
