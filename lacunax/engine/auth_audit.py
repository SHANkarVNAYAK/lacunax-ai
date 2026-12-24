"""JWT structural security auditor & harmless unsigned alg:none test-token builder (API2:2023)."""
from __future__ import annotations

import base64
import json
import time
from typing import Any

_SENSITIVE_CLAIM_KEYS = ("password", "passwd", "secret", "api_key", "apikey", "ssn", "pan", "card_number", "cvv", "private_key")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def is_jwt(token: str | None) -> bool:
    if not token:
        return False
    t = token.strip()
    if t.lower().startswith("bearer "):
        t = t[7:].strip()
    parts = t.split(".")
    return len(parts) == 3 and all(len(p) > 0 for p in parts[:2])


def _strip_bearer(token: str) -> str:
    t = token.strip()
    return t[7:].strip() if t.lower().startswith("bearer ") else t


def audit_jwt_token(token: str | None) -> dict[str, Any]:
    """Inspect a JWT's header & claims offline (never verifies secret or leaks raw signature)."""
    if not token or not is_jwt(token):
        return {"is_jwt": False, "issues": [], "header": {}, "payload_keys": []}

    raw = _strip_bearer(token)
    parts = raw.split(".")
    issues: list[dict[str, str]] = []
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8", errors="replace"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", errors="replace"))
    except Exception:
        return {"is_jwt": False, "issues": [{"severity": "INFO", "code": "JWT_MALFORMED", "detail": "Token has 3 dot segments but is not valid base64 JSON."}], "header": {}, "payload_keys": []}

    alg = str(header.get("alg", ""))
    if not alg or alg.lower() == "none":
        issues.append({"severity": "CRITICAL", "code": "JWT_ALG_NONE", "detail": f"Token uses unsafe algorithm '{alg or 'missing'}'."})
    elif alg.upper().startswith("HS"):
        issues.append({"severity": "LOW", "code": "JWT_SYMMETRIC_ALG", "detail": f"Token uses symmetric {alg}; verify strong CSPRNG secret (>=256-bit) and reject alg confusion."})

    if "jwk" in header or "jku" in header:
        issues.append({"severity": "HIGH", "code": "JWT_EMBEDDED_KEY_HEADER", "detail": "Header embeds jwk/jku — ensure verifier strictly pins trusted keys."})

    now = time.time()
    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        issues.append({"severity": "MEDIUM", "code": "JWT_NO_EXP", "detail": "Token payload has no 'exp' claim (non-expiring credential risk)."})
    elif isinstance(exp, (int, float)):
        if exp < now:
            issues.append({"severity": "INFO", "code": "JWT_EXPIRED", "detail": "Provided token appears expired; target should return HTTP 401."})
        elif isinstance(iat, (int, float)) and (exp - iat) > 86400:
            hrs = round((exp - iat) / 3600, 1)
            issues.append({"severity": "LOW", "code": "JWT_LONG_TTL", "detail": f"Token lifetime is {hrs}h (>24h); prefer short-lived access tokens + rotation."})

    for missing in ("iss", "aud"):
        if missing not in payload:
            issues.append({"severity": "LOW", "code": f"JWT_MISSING_{missing.upper()}", "detail": f"Payload omits '{missing}' claim (cross-service token replay risk)."})

    for k in payload:
        if any(s in str(k).lower() for s in _SENSITIVE_CLAIM_KEYS):
            issues.append({"severity": "HIGH", "code": "JWT_SENSITIVE_CLAIM", "detail": f"Potentially sensitive claim '{k}' stored inside base64-readable JWT payload."})

    return {
        "is_jwt": True,
        "header": header,
        "payload_keys": sorted(str(k) for k in payload.keys()),
        "alg": alg,
        "issues": issues,
    }


def forge_alg_none_jwt(token: str) -> str | None:
    """Construct an unsigned alg:none copy of a test JWT to probe API2 signature enforcement."""
    if not is_jwt(token):
        return None
    raw = _strip_bearer(token)
    parts = raw.split(".")
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8", errors="replace"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", errors="replace"))
    except Exception:
        return None
    forged_header = {**header, "alg": "none"}
    return f"{_b64url_encode(json.dumps(forged_header, separators=(',', ':')).encode())}.{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode())}."
