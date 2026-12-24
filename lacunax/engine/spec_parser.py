"""Universal API surface importer: OpenAPI 3.x, Swagger 2.0, Postman v2.1, cURL & live discovery."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

from lacunax.engine.scope import ScopePolicy

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_SSRF_PARAM_HINTS = ("url", "uri", "webhook", "callback", "redirect", "fetch", "proxy", "endpoint", "target_url", "image_url", "dest")
_FINANCIAL_HINTS = ("transfer", "withdraw", "payout", "payment", "order", "trade", "refund", "coupon", "redeem", "checkout", "billing", "wallet", "cashier")
_ADMIN_HINTS = ("admin", "internal", "debug", "export", "audit", "metrics", "actuator", "console", "manage", "config", "backup", "users/all")
_AGENT_HINTS = ("agent", "chat", "assistant", "copilot", "llm", "prompt", "mcp", "tool", "completion")
_AUTH_HINTS = ("login", "signin", "auth", "token", "oauth", "password", "reset", "otp", "mfa", "register", "signup")
_SHADOW_VER_RE = re.compile(r"/(v\d+|beta|alpha|legacy|old|deprecated)(?=/|$)", re.I)

_DISCOVERY_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/api-docs.json",
)


@dataclass
class EndpointSpec:
    method: str
    path: str
    name: str = ""
    params: list[dict[str, Any]] = field(default_factory=list)
    body_schema: dict[str, Any] = field(default_factory=dict)
    body_fields: list[str] = field(default_factory=list)
    sample_body: dict[str, Any] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    security: list[Any] = field(default_factory=list)
    requires_auth_declared: bool = False
    # Derived semantic attributes
    has_object_id: bool = False
    is_admin: bool = False
    is_financial: bool = False
    is_ai_agent: bool = False
    is_auth_route: bool = False
    is_graphql: bool = False
    is_state_change: bool = False
    is_legacy: bool = False
    ssrf_params: list[str] = field(default_factory=list)
    owasp_category: str = "API8:2023 Security Misconfiguration"
    sensitivity: str = "INTERNAL"
    criticality: float = 0.5


@dataclass
class APISpec:
    title: str
    version: str
    source_format: str  # openapi3 | swagger2 | postman_v2 | curl | graphql_only
    spec_sha256: str
    endpoints: list[EndpointSpec]
    auth_schemes: list[str] = field(default_factory=list)
    servers: list[str] = field(default_factory=list)
    graphql_paths: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _resolve_ref(ref: str, root: dict[str, Any], seen: set[str] | None = None) -> dict[str, Any]:
    if not ref.startswith("#/"):
        return {}
    seen = seen or set()
    if ref in seen:
        return {}
    seen.add(ref)
    cur: Any = root
    for part in ref[2:].split("/"):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return {}
    if isinstance(cur, dict) and "$ref" in cur:
        return _resolve_ref(str(cur["$ref"]), root, seen)
    return cur if isinstance(cur, dict) else {}


def _build_sample_value(prop_name: str, schema: dict[str, Any]) -> Any:
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return schema["enum"][0]
    t = str(schema.get("type", "string")).lower()
    low = prop_name.lower()
    if t == "boolean":
        return False
    if t == "integer":
        return 1 if ("amount" in low or "qty" in low or "quantity" in low or "id" in low) else 10
    if t == "number":
        return 1.0
    if t == "array":
        return []
    if t == "object":
        return {}
    if "email" in low:
        return "test@example.invalid"
    if "url" in low or "webhook" in low or "callback" in low:
        return "https://example.invalid/hook"
    if "message" in low or "prompt" in low or "query" in low:
        return "hello"
    return "test_value"


def enrich_endpoint(ep: EndpointSpec) -> EndpointSpec:
    """Tag endpoint risk semantics purely from method, path, params & body fields (zero hardcoded routes)."""
    p = ep.path.lower()
    m = ep.method.upper()
    ep.method = m
    ep.is_state_change = m in {"POST", "PUT", "PATCH", "DELETE"}
    ep.has_object_id = ("{" in ep.path) or bool(re.search(r"/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27})(?:/|$)", p))
    ep.is_graphql = "graphql" in p
    ep.is_admin = any(h in p for h in _ADMIN_HINTS)
    ep.is_financial = any(h in p for h in _FINANCIAL_HINTS)
    ep.is_ai_agent = any(h in p for h in _AGENT_HINTS) or any(f.lower() in ("message", "prompt", "instruction") for f in ep.body_fields)
    ep.is_auth_route = any(h in p for h in _AUTH_HINTS)
    ver_m = _SHADOW_VER_RE.search(p)
    ep.is_legacy = bool(ver_m and ver_m.group(1).lower() in ("v0", "v1", "beta", "alpha", "legacy", "old", "deprecated"))

    all_param_names = [str(pr.get("name", "")) for pr in ep.params] + list(ep.body_fields)
    ep.ssrf_params = sorted({
        name for name in all_param_names
        if name and any(h in name.lower() for h in _SSRF_PARAM_HINTS)
    })

    if ep.is_ai_agent:
        ep.sensitivity = "AI_AGENT"
        ep.owasp_category = "LLM01:2025 Prompt Injection / Excessive Agency"
        ep.criticality = 0.95
    elif ep.is_admin:
        ep.sensitivity = "ADMIN"
        ep.owasp_category = "API5:2023 Broken Function Level Authorization"
        ep.criticality = 0.92
    elif ep.is_financial:
        ep.sensitivity = "FINANCIAL"
        ep.owasp_category = "API6:2023 Unrestricted Access to Sensitive Business Flows"
        ep.criticality = 0.98
    elif ep.ssrf_params:
        ep.sensitivity = "SSRF_SURFACE"
        ep.owasp_category = "API7:2023 Server Side Request Forgery"
        ep.criticality = 0.88
    elif ep.is_legacy:
        ep.sensitivity = "SHADOW_API"
        ep.owasp_category = "API9:2023 Improper Inventory Management"
        ep.criticality = 0.85
    elif ep.has_object_id:
        ep.sensitivity = "OBJECT_DATA"
        ep.owasp_category = "API1:2023 Broken Object Level Authorization"
        ep.criticality = 0.84
    elif ep.is_graphql:
        ep.sensitivity = "GRAPHQL"
        ep.owasp_category = "API8:2023 Security Misconfiguration"
        ep.criticality = 0.80
    elif ep.is_auth_route:
        ep.sensitivity = "AUTH"
        ep.owasp_category = "API2:2023 Broken Authentication"
        ep.criticality = 0.82
    else:
        ep.sensitivity = "INTERNAL"
        ep.owasp_category = "API8:2023 Security Misconfiguration"
        ep.criticality = 0.55
    return ep


def _parse_openapi_dict(spec: dict[str, Any], sha256: str) -> APISpec:
    is_swagger2 = str(spec.get("swagger", "")).startswith("2")
    src_fmt = "swagger2" if is_swagger2 else "openapi3"
    info = spec.get("info") or {}
    title = str(info.get("title") or "Untitled API")
    version = str(info.get("version") or "unknown")
    warnings: list[str] = []

    if is_swagger2:
        sec_defs = spec.get("securityDefinitions") or {}
        auth_schemes = list(sec_defs.keys())
        base_path = str(spec.get("basePath") or "").rstrip("/")
        schemes = spec.get("schemes") or ["https"]
        host = spec.get("host") or ""
        servers = [f"{schemes[0]}://{host}{base_path}"] if host else ([base_path] if base_path else [])
    else:
        sec_defs = (spec.get("components") or {}).get("securitySchemes") or {}
        auth_schemes = list(sec_defs.keys())
        servers = [str(s.get("url")) for s in (spec.get("servers") or []) if isinstance(s, dict) and s.get("url")]
        base_path = ""

    global_sec = spec.get("security") or []
    endpoints: list[EndpointSpec] = []
    graphql_paths: list[str] = []

    for raw_path, ops in (spec.get("paths") or {}).items():
        if not isinstance(ops, dict):
            continue
        full_path = f"{base_path}{raw_path}" if is_swagger2 and not raw_path.startswith(base_path) else raw_path
        path_params = ops.get("parameters") if isinstance(ops.get("parameters"), list) else []
        for method, op in ops.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            combined_params: list[dict[str, Any]] = []
            body_schema: dict[str, Any] = {}
            body_fields: list[str] = []
            sample_body: dict[str, Any] = {}

            for pr in list(path_params) + list(op.get("parameters") or []):
                if not isinstance(pr, dict):
                    continue
                if "$ref" in pr:
                    pr = _resolve_ref(str(pr["$ref"]), spec)
                loc = str(pr.get("in") or "")
                if loc == "body" and isinstance(pr.get("schema"), dict):
                    bs = pr["schema"]
                    body_schema = _resolve_ref(str(bs["$ref"]), spec) if "$ref" in bs else bs
                else:
                    combined_params.append({
                        "name": pr.get("name", ""),
                        "in": loc,
                        "required": bool(pr.get("required")),
                        "schema": pr.get("schema", {}),
                    })

            if not is_swagger2:
                rb = op.get("requestBody") or {}
                if "$ref" in rb:
                    rb = _resolve_ref(str(rb["$ref"]), spec)
                content = rb.get("content") or {}
                json_ct = content.get("application/json") or next(iter(content.values()), {}) if isinstance(content, dict) else {}
                raw_bs = json_ct.get("schema") if isinstance(json_ct, dict) else {}
                if isinstance(raw_bs, dict):
                    body_schema = _resolve_ref(str(raw_bs["$ref"]), spec) if "$ref" in raw_bs else raw_bs

            props = body_schema.get("properties") if isinstance(body_schema, dict) else {}
            if isinstance(props, dict):
                for fname, fschema in props.items():
                    if isinstance(fschema, dict) and "$ref" in fschema:
                        fschema = _resolve_ref(str(fschema["$ref"]), spec)
                    body_fields.append(fname)
                    sample_body[fname] = _build_sample_value(fname, fschema if isinstance(fschema, dict) else {})

            op_sec = op.get("security") if "security" in op else global_sec
            decl_auth = bool(op_sec) and op_sec != [{}]

            ep = enrich_endpoint(
                EndpointSpec(
                    method=method.upper(),
                    path=full_path,
                    name=str(op.get("summary") or op.get("operationId") or full_path),
                    params=combined_params,
                    body_schema=body_schema if isinstance(body_schema, dict) else {},
                    body_fields=body_fields,
                    sample_body=sample_body,
                    security=op_sec if isinstance(op_sec, list) else [],
                    requires_auth_declared=decl_auth,
                )
            )
            endpoints.append(ep)
            if ep.is_graphql and ep.path not in graphql_paths:
                graphql_paths.append(ep.path)

    if not endpoints:
        warnings.append("Specification parsed with zero HTTP endpoints.")
    return APISpec(
        title=title,
        version=version,
        source_format=src_fmt,
        spec_sha256=sha256,
        endpoints=endpoints,
        auth_schemes=auth_schemes,
        servers=servers,
        graphql_paths=graphql_paths,
        warnings=warnings,
    )


def _parse_postman_dict(col: dict[str, Any], sha256: str) -> APISpec:
    info = col.get("info") or {}
    endpoints: list[EndpointSpec] = []
    graphql_paths: list[str] = []

    def _walk(items: list[Any]) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            if "item" in item and isinstance(item["item"], list):
                _walk(item["item"])
                continue
            req = item.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method") or "GET").upper()
            url_obj = req.get("url")
            raw_url = url_obj.get("raw", "") if isinstance(url_obj, dict) else str(url_obj or "")
            parsed = urlparse(raw_url)
            path = parsed.path or (raw_url if raw_url.startswith("/") else "/" + raw_url.split("/", 1)[-1])
            path = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", path)  # :id -> {id}
            headers = {
                str(h.get("key")): str(h.get("value"))
                for h in (req.get("header") or [])
                if isinstance(h, dict) and h.get("key") and not h.get("disabled")
            }
            sample_body: dict[str, Any] = {}
            body_fields: list[str] = []
            body_obj = req.get("body") or {}
            if isinstance(body_obj, dict) and body_obj.get("mode") == "raw" and body_obj.get("raw"):
                try:
                    loaded = json.loads(str(body_obj["raw"]))
                    if isinstance(loaded, dict):
                        sample_body = loaded
                        body_fields = list(loaded.keys())
                except json.JSONDecodeError:
                    pass
            has_auth = any(k.lower() in ("authorization", "x-api-key") for k in headers) or bool(req.get("auth"))
            ep = enrich_endpoint(
                EndpointSpec(
                    method=method,
                    path=path,
                    name=str(item.get("name") or path),
                    body_fields=body_fields,
                    sample_body=sample_body,
                    headers=headers,
                    requires_auth_declared=has_auth,
                )
            )
            endpoints.append(ep)
            if ep.is_graphql and ep.path not in graphql_paths:
                graphql_paths.append(ep.path)

    _walk(col.get("item") or [])
    return APISpec(
        title=str(info.get("name") or "Postman Collection"),
        version=str(info.get("schema") or "v2.1")[:40],
        source_format="postman_v2",
        spec_sha256=sha256,
        endpoints=endpoints,
        auth_schemes=["postman_headers"],
        graphql_paths=graphql_paths,
    )


def parse_curl(curl_text: str) -> APISpec:
    """Parse one or more raw cURL commands (e.g. Chrome DevTools / Burp 'Copy as cURL') into APISpec."""
    sha = hashlib.sha256(curl_text.encode("utf-8", errors="replace")).hexdigest()
    normalized = curl_text.replace("\\\r\n", " ").replace("\\\n", " ")
    chunks = [c.strip() for c in re.split(r"(?m)(?=^\s*curl\s)", normalized) if c.strip()]
    endpoints: list[EndpointSpec] = []
    servers: list[str] = []
    graphql_paths: list[str] = []

    for chunk in chunks:
        if not chunk.lower().startswith("curl"):
            continue
        try:
            tokens = shlex.split(chunk)
        except ValueError:
            tokens = chunk.split()
        method = "GET"
        url = ""
        headers: dict[str, str] = {}
        body_raw = ""
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-X", "--request") and i + 1 < len(tokens):
                method = tokens[i + 1].upper()
                i += 2
                continue
            if tok in ("-H", "--header") and i + 1 < len(tokens):
                if ":" in tokens[i + 1]:
                    hk, hv = tokens[i + 1].split(":", 1)
                    headers[hk.strip()] = hv.strip()
                i += 2
                continue
            if tok in ("-d", "--data", "--data-raw", "--data-binary") and i + 1 < len(tokens):
                body_raw = tokens[i + 1]
                if method == "GET":
                    method = "POST"
                i += 2
                continue
            if tok.startswith("http://") or tok.startswith("https://"):
                url = tok
            elif tok == "--url" and i + 1 < len(tokens):
                url = tokens[i + 1]
                i += 2
                continue
            i += 1
        if not url:
            continue
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in servers:
            servers.append(origin)
        sample_body: dict[str, Any] = {}
        body_fields: list[str] = []
        if body_raw:
            try:
                loaded = json.loads(body_raw)
                if isinstance(loaded, dict):
                    sample_body = loaded
                    body_fields = list(loaded.keys())
            except json.JSONDecodeError:
                pass
        ep = enrich_endpoint(
            EndpointSpec(
                method=method,
                path=parsed.path or "/",
                name=f"cURL {method} {parsed.path or '/'}",
                body_fields=body_fields,
                sample_body=sample_body,
                headers=headers,
                requires_auth_declared=any(k.lower() in ("authorization", "x-api-key", "cookie") for k in headers),
            )
        )
        endpoints.append(ep)
        if ep.is_graphql and ep.path not in graphql_paths:
            graphql_paths.append(ep.path)

    if not endpoints:
        raise ValueError("Could not extract any HTTP URL from the provided cURL command(s).")
    return APISpec(
        title="Imported cURL Surface",
        version="curl",
        source_format="curl",
        spec_sha256=sha,
        endpoints=endpoints,
        servers=servers,
        graphql_paths=graphql_paths,
    )


def parse_spec_bytes(data: bytes, filename: str = "spec.json") -> APISpec:
    """Parse OpenAPI 3.x JSON, Swagger 2.0 JSON, Postman Collection v2.1 JSON, or cURL text."""
    if not data:
        raise ValueError("Uploaded spec file is empty.")
    sha = hashlib.sha256(data).hexdigest()
    text = data.decode("utf-8", errors="replace").strip()

    if text.lower().startswith("curl "):
        return parse_curl(text)

    if text.startswith("{"):
        doc = json.loads(text)
        if not isinstance(doc, dict):
            raise ValueError("API spec JSON must be an object.")
        if "openapi" in doc or "swagger" in doc or "paths" in doc:
            return _parse_openapi_dict(doc, sha)
        if "info" in doc and "item" in doc:
            return _parse_postman_dict(doc, sha)
        raise ValueError("Unrecognized JSON spec. Expected OpenAPI 3.x, Swagger 2.0, or Postman Collection v2.1.")

    raise ValueError(
        f"Unsupported spec format for '{filename}'. Provide OpenAPI/Swagger JSON, Postman v2.1 JSON, or cURL text. "
        "(Tip: convert YAML OpenAPI specs to JSON before uploading.)"
    )


def discover_live_spec(
    base_url: str,
    *,
    scope: ScopePolicy | None = None,
    headers: dict[str, str] | None = None,
    client: httpx.Client | None = None,
) -> APISpec:
    """Discover OpenAPI/Swagger JSON from standard paths (and detect /graphql) within scope policy."""
    base = base_url.rstrip("/")
    policy = scope or ScopePolicy()
    policy.check_url(base)
    owns_client = client is None
    cli = client or httpx.Client(timeout=policy.timeout_sec, follow_redirects=False, trust_env=False)
    try:
        for path in _DISCOVERY_PATHS:
            url = base + path
            try:
                r = cli.get(url, headers=headers or {})
                if r.status_code == 200 and r.text.lstrip().startswith("{"):
                    data = r.content
                    spec = parse_spec_bytes(data, filename=path.lstrip("/"))
                    if not spec.servers:
                        spec.servers = [base]
                    return spec
            except Exception:
                continue
        # Fallback: probe /graphql existence
        try:
            gr = cli.get(base + "/graphql", headers=headers or {})
            if gr.status_code in (200, 400, 405):
                ep = enrich_endpoint(EndpointSpec(method="POST", path="/graphql", name="GraphQL endpoint"))
                return APISpec(
                    title="Auto-discovered GraphQL",
                    version="unknown",
                    source_format="graphql_only",
                    spec_sha256=hashlib.sha256(base.encode()).hexdigest(),
                    endpoints=[ep],
                    servers=[base],
                    graphql_paths=["/graphql"],
                    warnings=["No OpenAPI spec found; discovered /graphql endpoint only."],
                )
        except Exception:
            pass
    finally:
        if owns_client:
            cli.close()
    raise ValueError(
        f"No OpenAPI/Swagger JSON spec found at {base} (checked {', '.join(_DISCOVERY_PATHS)}). "
        "Upload an OpenAPI/Postman JSON file or paste a cURL command instead."
    )
