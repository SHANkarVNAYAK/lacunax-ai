"""2. Semantic understanding: tag sensitivity, trust boundaries, OWASP/DPDP, and asset criticality."""


def tag(endpoints):
    for e in endpoints:
        p = e["path"].lower()
        m = e["method"].upper()
        e["object_id"] = "{" in p
        e["admin"] = "admin" in p
        e["ai_agent"] = "agent" in p
        e["legacy"] = "/v1/" in p
        e["state_change"] = m != "GET"

        if e["ai_agent"]:
            e["sensitivity"] = "AI_AGENT"
            e["trust_boundary"] = "agent-tool-boundary"
            e["owasp_api"] = "LLM01:2025 Prompt Injection / Excessive Agency"
            e["dpdp_category"] = "Unauthorized Automated Processing (Sec 8)"
            e["criticality"] = 0.95
        elif e["admin"]:
            e["sensitivity"] = "ADMIN"
            e["trust_boundary"] = "privilege-escalation"
            e["owasp_api"] = "API5:2023 Broken Function Level Authorization"
            e["dpdp_category"] = "Bulk Personal Data Export (Sec 8(5))"
            e["criticality"] = 0.85
        elif e["state_change"] and "transfer" in p:
            e["sensitivity"] = "FINANCIAL"
            e["trust_boundary"] = "state-mutation"
            e["owasp_api"] = "API1:2023 Broken Object Level Authorization"
            e["dpdp_category"] = "Financial Transaction Integrity"
            e["criticality"] = 1.0
        elif "statement" in p:
            e["sensitivity"] = "PII + FINANCIAL"
            e["trust_boundary"] = "cross-tenant"
            e["owasp_api"] = "API1:2023 Broken Object Level Authorization"
            e["dpdp_category"] = "Personal & Financial Data (Sec 2(t))"
            e["criticality"] = 0.92
        elif e["legacy"]:
            e["sensitivity"] = "PII"
            e["trust_boundary"] = "shadow-api-cross-tenant"
            e["owasp_api"] = "API9:2023 Improper Inventory Management"
            e["dpdp_category"] = "Personal Data Exposure (Sec 8(5))"
            e["criticality"] = 0.88
        else:
            e["sensitivity"] = "PII" if e["object_id"] else "INTERNAL"
            e["trust_boundary"] = "cross-tenant" if e["object_id"] else "none"
            e["owasp_api"] = "API1:2023 Broken Object Level Authorization" if e["object_id"] else "API8:2023 Security Misconfiguration"
            e["dpdp_category"] = "Personal Data (Sec 2(t))" if e["object_id"] else "General"
            e["criticality"] = 0.78 if e["object_id"] else 0.5
    return endpoints
