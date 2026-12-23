"""Optional LLM. It only proposes text; it never runs anything."""
import os, json

def ask(prompt):
    if not os.getenv("ANTHROPIC_API_KEY"): return ""
    try:
        import anthropic
        r = anthropic.Anthropic().messages.create(
            model=os.getenv("LLM_MODEL", "claude-haiku-5-5"), max_tokens=1500,
            messages=[{"role": "user", "content": prompt}])
        return "".join(b.text for b in r.content if b.type == "text")
    except Exception as e:
        return f"(LLM unavailable: {e})"

def chains(endpoints, names):
    """Ask for extra chains, keep only ones built from known endpoints."""
    out = ask("Propose API attack chains for authorised testing. Reply with only a JSON list of "
              f"lists using these names exactly: {names}. Endpoints: {json.dumps(endpoints)}")
    try:
        data = json.loads(out[out.index("["):out.rindex("]") + 1])
        return [c for c in data if isinstance(c, list) and c and all(s in names for s in c)][:5]
    except (ValueError, TypeError):
        return []
