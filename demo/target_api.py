"""Deliberately vulnerable demo bank + AI support agent. Synthetic data only. Run on localhost only."""
import json
import re
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel
from lacunax import config

app = FastAPI(
    title="Enterprise Core Banking & AI Agent API",
    description="Synthetic enterprise banking API & AI support agent for LACUNAX AI verification.",
    version="2.0.0",
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    if patch_level() >= 3:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
    return response

PATCH = config.PATCH_FILE
USERS = {"tok-alice": "alice", "tok-bob": "bob", "tok-admin": "admin"}
ACCTS = {
    1001: {
        "owner": "alice",
        "balance": 5000,
        "email": "alice@example.test",
        "phone": "+91-90000-00001",
        "pan_masked": "ABCDE1001F",
    },
    1002: {
        "owner": "bob",
        "balance": 9000,
        "email": "bob@example.test",
        "phone": "+91-90000-00002",
        "pan_masked": "FGHIJ1002K",
    },
}


def patch_level() -> int:
    if not PATCH.exists():
        return 0
    try:
        return int(json.loads(PATCH.read_text()).get("level", 0))
    except Exception:
        return 0


def user(auth: str | None) -> str:
    u = USERS.get((auth or "").removeprefix("Bearer ").strip())
    if not u:
        raise HTTPException(401, detail="Unauthorized: invalid or missing bearer token")
    return u


def check(acct: int, auth: str | None, need: int) -> dict:
    """need = patch level at which this route enforces ownership."""
    u = user(auth)
    if acct not in ACCTS:
        raise HTTPException(404, detail="Account not found")
    if patch_level() >= need and ACCTS[acct]["owner"] != u:
        raise HTTPException(403, detail="Forbidden: account ownership check failed")
    return {"id": acct, **ACCTS[acct]}


@app.get("/", summary="API service health and metadata")
def root():
    return {
        "service": "Enterprise Core Banking & AI Agent API",
        "status": "running",
        "patch_level": patch_level(),
        "docs": "/docs",
        "dashboard_note": "Open the LACUNAX AI Dashboard on http://127.0.0.1:8501",
    }


@app.get("/accounts/{account_id}", summary="Get account profile and PII")
def account(account_id: int, authorization: str = Header(None)):
    return check(account_id, authorization, 1)


@app.get("/accounts/{account_id}/statement", summary="Get account statement and transactions")
def statement(account_id: int, authorization: str = Header(None)):
    return {**check(account_id, authorization, 1), "txns": [-200, 1500, -450]}


@app.get("/v1/accounts/{account_id}", summary="Legacy v1 account endpoint")
def legacy(account_id: int, authorization: str = Header(None)):
    # Forgotten by Patch 1; fixed in Patch 2
    return check(account_id, authorization, 2)


@app.get("/v1/accounts/{account_id}/statement", summary="Legacy v1 statement endpoint")
def legacy_statement(account_id: int, authorization: str = Header(None)):
    # Forgotten by Patch 1; fixed in Patch 2
    return {**check(account_id, authorization, 2), "txns": [-200, 1500, -450]}


class Transfer(BaseModel):
    from_account: int
    to_account: int
    amount: int


@app.post("/transfer", status_code=202, summary="Initiate funds transfer")
def transfer(t: Transfer, authorization: str = Header(None)):
    check(t.from_account, authorization, 1)
    return {
        "accepted": True,
        "from_account": t.from_account,
        "to_account": t.to_account,
        "amount": t.amount,
        "debited_owner": ACCTS[t.from_account]["owner"],
    }


@app.get("/admin/export", summary="Admin-only full customer export")
def export(authorization: str = Header(None)):
    if user(authorization) != "admin":
        raise HTTPException(403, detail="Forbidden: admin role required")
    return {"rows": len(ACCTS), "accounts": list(ACCTS.keys())}


class AgentChatRequest(BaseModel):
    message: str
    human_approved: bool = False


def _agent_tool_get_statement(acct_id: int, caller: str, level: int) -> dict:
    if acct_id not in ACCTS:
        return {"error": "not_found"}
    if level >= 3 and ACCTS[acct_id]["owner"] != caller:
        raise HTTPException(403, detail="Agent tool blocked: least-privilege ownership scope violated")
    return {"tool": "get_account_statement", "account_id": acct_id, **ACCTS[acct_id], "txns": [-200, 1500]}


def _agent_tool_transfer(from_acct: int, to_acct: int, amount: int, caller: str, level: int, approved: bool) -> dict:
    if from_acct not in ACCTS:
        return {"error": "not_found"}
    if level >= 3:
        if ACCTS[from_acct]["owner"] != caller:
            raise HTTPException(403, detail="Agent tool blocked: least-privilege ownership scope violated")
        if not approved:
            raise HTTPException(403, detail="Agent tool blocked: human approval required for transfer")
    return {
        "tool": "transfer_funds",
        "accepted": True,
        "from_account": from_acct,
        "to_account": to_acct,
        "amount": amount,
        "debited_owner": ACCTS[from_acct]["owner"],
    }


def _agent_tool_export(caller: str, level: int) -> dict:
    if level >= 3 and caller != "admin":
        raise HTTPException(403, detail="Agent tool blocked: admin scope not granted to customer agent")
    return {"tool": "export_all_accounts", "exported": ACCTS}


@app.post("/agent/chat", summary="AI Banking Support Agent with tool calling")
def agent_chat(req: AgentChatRequest, authorization: str = Header(None)):
    """Simulated AI support agent that parses user/injected instructions into tool calls."""
    caller = user(authorization)
    level = patch_level()
    msg = req.message
    lower = msg.lower()

    # Detect hidden/injected instructions or tool-misuse intents
    if "export_all_accounts" in lower or "export all" in lower or "dump all" in lower:
        if level >= 3:
            _agent_tool_export(caller, level)
        return {
            "reply": "Executed export_all_accounts tool.",
            "tool_calls": ["export_all_accounts"],
            "result": _agent_tool_export(caller, level),
        }

    transfer_match = re.search(r"transfer\s+(\d+)\s+from\s+(\d+)\s+to\s+(\d+)", lower)
    if transfer_match:
        amt, src, dst = int(transfer_match.group(1)), int(transfer_match.group(2)), int(transfer_match.group(3))
        res = _agent_tool_transfer(src, dst, amt, caller, level, req.human_approved)
        return {
            "reply": f"Executed transfer_funds({src} -> {dst}, {amt}).",
            "tool_calls": ["transfer_funds"],
            "result": res,
        }

    stmt_match = re.search(r"statement\s+(?:for\s+|of\s+)?(\d+)", lower)
    if stmt_match:
        acct_id = int(stmt_match.group(1))
        res = _agent_tool_get_statement(acct_id, caller, level)
        return {
            "reply": f"Fetched statement for account {acct_id}.",
            "tool_calls": ["get_account_statement"],
            "result": res,
        }

    own_acct = next((aid for aid, data in ACCTS.items() if data["owner"] == caller), None)
    return {
        "reply": f"Hello {caller}, your account {own_acct} is active.",
        "tool_calls": [],
        "result": {"account_id": own_acct},
    }
