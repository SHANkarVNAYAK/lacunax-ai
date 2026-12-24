"""Enterprise remediation engine: production code-fix diffs & HTTP security headers audit."""
import httpx
from . import config

SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
}


def audit_security_headers() -> list[dict]:
    """Audit OWASP API8:2023 security headers on the target API."""
    config.ensure_loopback(config.BASE)
    r = httpx.get(
        f"{config.BASE}/accounts/{config.MINE}",
        headers={"Authorization": f"Bearer {config.ATTACKER}"},
        timeout=5,
        follow_redirects=False,
        trust_env=False,
    )
    actual = {k.lower(): v for k, v in r.headers.items()}
    findings = []
    for header, expected in SECURITY_HEADERS.items():
        val = actual.get(header)
        findings.append({
            "header": header,
            "expected": expected,
            "actual": val or "MISSING",
            "status": "PASS" if val and expected.lower() in val.lower() else "FAIL",
        })
    return findings


PATCH_DIFFS = {
    1: {
        "title": "Patch 1: Enforce Object-Level Ownership Middleware (API1:2023 BOLA)",
        "file": "app/dependencies/authz.py",
        "diff": """--- a/app/dependencies/authz.py
+++ b/app/dependencies/authz.py
@@ -12,6 +12,9 @@ def verify_account_access(account_id: int, current_user: User):
     record = db.get_account(account_id)
     if not record:
         raise HTTPException(status_code=404, detail="Account not found")
+    if record.owner_id != current_user.id and current_user.role != "admin":
+        audit_log.warn("BOLA_BLOCKED", user=current_user.id, target=account_id)
+        raise HTTPException(status_code=403, detail="Forbidden: ownership check failed")
     return record
""",
    },
    2: {
        "title": "Patch 2: Decommission / Guard Legacy Shadow Routes (API9:2023)",
        "file": "app/routers/legacy_v1.py",
        "diff": """--- a/app/routers/legacy_v1.py
+++ b/app/routers/legacy_v1.py
@@ -1,6 +1,8 @@
-@router.get("/v1/accounts/{account_id}")
-def legacy_account(account_id: int):
-    return db.get_account(account_id)
+@router.get("/v1/accounts/{account_id}", dependencies=[Depends(verify_account_access)])
+def legacy_account(account_id: int, current_user: User = Depends(get_current_user)):
+    # Route guarded by shared ownership policy; scheduled for deprecation
+    return verify_account_access(account_id, current_user)
""",
    },
    3: {
        "title": "Patch 3: AI Agent Least-Privilege Tool Scopes, HITL Gate & Security Headers",
        "file": "app/agent/guardrails.py",
        "diff": """--- a/app/agent/guardrails.py
+++ b/app/agent/guardrails.py
@@ -8,5 +8,12 @@ def execute_agent_tool(tool_name: str, args: dict, caller: User, approved: bool):
-    return TOOL_REGISTRY[tool_name](**args)
+    if tool_name in ADMIN_ONLY_TOOLS and caller.role != "admin":
+        raise HTTPException(status_code=403, detail="Agent scope violation: admin tool denied")
+    if "account_id" in args or "from_account" in args:
+        target = args.get("account_id") or args.get("from_account")
+        verify_account_access(target, caller)
+    if tool_name in HIGH_RISK_TOOLS and not approved:
+        raise HTTPException(status_code=403, detail="Human-in-the-loop approval required")
+    return TOOL_REGISTRY[tool_name](**args)
""",
    },
}


def get_remediation_diffs(up_to_level: int = 3) -> list[dict]:
    return [PATCH_DIFFS[lvl] for lvl in sorted(PATCH_DIFFS) if lvl <= max(1, up_to_level)]
