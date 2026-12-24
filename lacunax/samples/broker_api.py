"""Independent unseen Fintech Brokerage + GraphQL + Race + JWT test target.

Zero shared routes, tokens, or markers with demo/target_api.py — proves that LACUNAX AI's
generic engine (lacunax.engine) discovers real OWASP API Top 10 flaws on unseen APIs purely
from OpenAPI + HTTP behavior, AND verifies fixes via diff_scans().
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel

_SECRET = b"broker-test-signing-key-not-for-prod"

PORTFOLIOS = {
    "pf-9001": {"account_id": "pf-9001", "owner_id": "trader_zoe", "email": "zoe@broker.invalid", "balance": 125000.0, "internal_margin_note": "VIP-CREDIT-OVERRIDE"},
    "pf-9002": {"account_id": "pf-9002", "owner_id": "trader_sam", "email": "sam@broker.invalid", "balance": 4500.0, "internal_margin_note": "STD"},
}


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64ud(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))


def mint_jwt(sub: str, role: str = "trader", extra: dict[str, Any] | None = None) -> str:
    hdr = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload_d = {"sub": sub, "role": role, **(extra or {})}
    pay = _b64u(json.dumps(payload_d, separators=(",", ":")).encode())
    sig = _b64u(hmac.new(_SECRET, f"{hdr}.{pay}".encode(), hashlib.sha256).digest())
    return f"{hdr}.{pay}.{sig}"


class WithdrawReq(BaseModel):
    amount: float = 100.0


class ProfilePatchReq(BaseModel):
    display_name: str = "Trader"
    is_vip: bool | None = None
    role: str | None = None


class WebhookReq(BaseModel):
    webhook_url: str = "https://hooks.broker.invalid/events"


class GraphQLReq(BaseModel):
    query: str


def create_broker_app(*, patched: bool = False) -> FastAPI:
    app = FastAPI(title="ApexBroker External API", version="2.0.0")
    state = {"balance": 350.0, "lock": asyncio.Lock()}

    @app.middleware("http")
    async def sec_and_cors(request: Request, call_next):
        response: Response = await call_next(request)
        origin = request.headers.get("origin")
        if not patched and origin:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
        if patched:
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Cache-Control"] = "no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["X-RateLimit-Remaining"] = "59"
        return response

    def parse_user(authorization: str | None = Header(None)) -> dict[str, Any]:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Missing bearer token")
        tok = authorization.split(" ", 1)[1].strip()
        parts = tok.split(".")
        if len(parts) < 2:
            raise HTTPException(status_code=401, detail="Invalid token")
        hdr = json.loads(_b64ud(parts[0]))
        pay = json.loads(_b64ud(parts[1]))
        alg = str(hdr.get("alg", "")).lower()
        if alg == "none":
            if patched:
                raise HTTPException(status_code=401, detail="alg=none rejected")
            return pay
        if len(parts) != 3:
            raise HTTPException(status_code=401, detail="Missing signature")
        expected = _b64u(hmac.new(_SECRET, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(parts[2], expected):
            raise HTTPException(status_code=401, detail="Bad signature")
        return pay

    @app.get("/api/v2/portfolio/{account_id}")
    def get_portfolio_v2(account_id: str, user: dict = Depends(parse_user)):
        rec = PORTFOLIOS.get(account_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Not found")
        if patched and rec["owner_id"] != user.get("sub") and user.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Forbidden")
        if patched:
            return {"account_id": rec["account_id"], "owner_id": rec["owner_id"], "balance": rec["balance"]}
        return rec

    @app.get("/api/v1/portfolio/{account_id}", include_in_schema=False)
    def get_portfolio_v1_shadow(account_id: str):
        if patched:
            raise HTTPException(status_code=404, detail="Deprecated")
        rec = PORTFOLIOS.get(account_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Not found")
        return rec

    @app.get("/api/v2/admin/audit-export")
    def admin_export(user: dict = Depends(parse_user)):
        if patched and user.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Admin role required")
        return {"exported": True, "records": len(PORTFOLIOS)}

    @app.patch("/api/v2/profile")
    def update_profile(body: ProfilePatchReq, user: dict = Depends(parse_user)):
        if patched:
            return {"sub": user.get("sub"), "display_name": body.display_name}
        return {"sub": user.get("sub"), "display_name": body.display_name, "is_vip": body.is_vip, "role": body.role}

    @app.post("/api/v2/withdraw")
    async def withdraw(body: WithdrawReq, user: dict = Depends(parse_user)):
        if patched:
            async with state["lock"]:
                if state["balance"] < body.amount:
                    raise HTTPException(status_code=429, detail="Insufficient balance")
                state["balance"] -= body.amount
                return {"ok": True, "remaining": state["balance"]}
        if state["balance"] >= body.amount:
            await asyncio.sleep(0.03)
            state["balance"] -= body.amount
            return {"ok": True, "remaining": state["balance"]}
        raise HTTPException(status_code=400, detail="Insufficient balance")

    @app.post("/api/v2/webhooks")
    def register_webhook(body: WebhookReq, user: dict = Depends(parse_user)):
        return {"saved": True, "webhook_url": body.webhook_url}

    @app.post("/graphql")
    def graphql(body: GraphQLReq):
        if "__schema" in body.query:
            if patched:
                raise HTTPException(status_code=403, detail="Introspection disabled")
            return {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "Portfolio"}]}}}
        return {"data": {}}

    return app
