"""1. Ingestion: read the full OpenAPI spec (paths, parameters, schemas, auth schemes)."""
import httpx
from . import config

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}


def load():
    config.ensure_loopback(config.BASE)
    r = httpx.get(config.BASE + "/openapi.json", timeout=5, follow_redirects=False, trust_env=False)
    r.raise_for_status()
    spec = r.json()
    schemas = spec.get("components", {}).get("schemas", {})
    security_schemes = list(spec.get("components", {}).get("securitySchemes", {}).keys())

    endpoints = []
    for path, ops in spec.get("paths", {}).items():
        for method, op in ops.items():
            if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            params = [p.get("name") for p in op.get("parameters", []) if isinstance(p, dict)]
            body_fields = []
            req_body = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema", {})
            if "$ref" in req_body:
                ref_name = req_body["$ref"].split("/")[-1]
                body_fields = list(schemas.get(ref_name, {}).get("properties", {}).keys())
            elif "properties" in req_body:
                body_fields = list(req_body["properties"].keys())

            endpoints.append({
                "method": method.upper(),
                "path": path,
                "name": op.get("summary") or op.get("operationId") or path,
                "params": params,
                "body_fields": body_fields,
                "security": op.get("security", security_schemes),
            })
    return endpoints
