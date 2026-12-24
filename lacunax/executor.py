"""4. Safe executor: allowlisted requests to one local target only, with timing and redaction."""
import re
import time
from urllib.parse import urlparse
import httpx
from . import config

ALLOWED = [
    ("GET", r"(/v1)?/accounts/0?\d{4}/?"),
    ("GET", r"(/v1)?/accounts/0?\d{4}/statement/?"),
    ("POST", r"/transfer/?"),
    ("GET", r"/admin/export/?"),
    ("POST", r"/agent/chat/?"),
]

# Restrict numeric account IDs in allowlist to known synthetic test range (1001-1002 or padded)
SAFE_ACCOUNT_RE = re.compile(r"^(/v1)?/accounts/0?(1001|1002)(/statement)?/?$")


def allowed(method: str, url: str) -> bool:
    if method == "GET" and "/accounts/" in url:
        return bool(SAFE_ACCOUNT_RE.fullmatch(url))
    return any(method == m and re.fullmatch(p, url) for m, p in ALLOWED)


SENSITIVE_HEADERS = {"authorization", "x-api-key", "cookie", "x-auth-token"}


def _redact_headers(headers: dict | None) -> dict:
    h = {}
    for k, v in (headers or {}).items():
        h[k] = "***REDACTED***" if k.lower() in SENSITIVE_HEADERS else v
    return h


def run(method: str, url: str, body=None, headers=None):
    config.ensure_loopback(config.BASE)
    if not allowed(method, url):
        raise PermissionError(f"blocked by allowlist: {method} {url}")

    h = {"Authorization": f"Bearer {config.ATTACKER}", **(headers or {})}
    if headers and "Authorization" in headers and headers["Authorization"] is None:
        h.pop("Authorization", None)
    t0 = time.perf_counter()
    r = httpx.request(
        method,
        config.BASE + url,
        json=body,
        headers=h,
        timeout=5,
        follow_redirects=False,
        trust_env=False,
    )
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)

    if r.status_code in (401, 403, 404, 405, 422):
        label = "DISPROVEN"
        rationale = f"Target enforced access control / rejected request (HTTP {r.status_code})."
    elif r.is_success and (
        config.VICTIM_NAME in r.text
        or str(config.VICTIM) in r.text
        or '"exported"' in r.text
    ):
        label = "PROVEN"
        rationale = f"Attacker ({config.ATTACKER}) accessed victim ({config.VICTIM_NAME}) data/action (HTTP {r.status_code})."
    else:
        label = "INFERRED"
        rationale = f"Request succeeded (HTTP {r.status_code}) without definitive victim marker."

    safe_headers = _redact_headers(headers)
    return {
        "request": f"{method} {url} {body or ''} {safe_headers or ''}".strip(),
        "method": method,
        "url": url,
        "status": r.status_code,
        "duration_ms": duration_ms,
        "response": r.text[:600],
        "label": label,
        "rationale": rationale,
    }
