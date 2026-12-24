"""Self-learning adaptive threat memory: learns from scan & bypass outcomes to prioritize high-yield attack families."""
import sqlite3
from contextlib import closing
from . import config

CATEGORY_RULES = [
    ("AI Agent Prompt Injection", lambda k: "agent" in k.lower()),
    ("Legacy / Shadow API (/v1)", lambda k: "/v1" in k.lower()),
    ("Header Spoof / Verb Tampering", lambda k: any(x in k.lower() for x in ("override", "x-", "accept-version", "host"))),
    ("Broken Auth / Token Abuse", lambda k: any(x in k.lower() for x in ("token", "auth", "unauthenticated", "basic"))),
    ("Mass Assignment / State Mutation", lambda k: any(x in k.lower() for x in ("transfer", "mass assignment"))),
    ("BOLA / IDOR (Object ID)", lambda k: any(x in k.lower() for x in ("bola", "padded", "statement", "accounts"))),
]


def classify_vector(name: str) -> str:
    for category, matcher in CATEGORY_RULES:
        if matcher(name):
            return category
    return "General API Probe"


def _init_table(db):
    db.execute(
        "CREATE TABLE IF NOT EXISTS threat_memory("
        "category TEXT PRIMARY KEY,"
        "attempts INTEGER DEFAULT 0,"
        "proven_hits INTEGER DEFAULT 0,"
        "adaptive_weight REAL DEFAULT 1.0,"
        "last_updated DATETIME DEFAULT CURRENT_TIMESTAMP)"
    )


def record_outcomes(outcomes: dict[str, str]):
    """Update adaptive threat memory from {vector_or_path: label} outcomes."""
    with closing(sqlite3.connect(config.DB, timeout=10.0)) as db, db:
        _init_table(db)
        for name, label in outcomes.items():
            cat = classify_vector(name)
            hit = 1 if label == "PROVEN" else 0
            row = db.execute(
                "SELECT attempts, proven_hits FROM threat_memory WHERE category=?",
                (cat,),
            ).fetchone()
            attempts = (row[0] if row else 0) + 1
            hits = (row[1] if row else 0) + hit
            hit_rate = hits / attempts
            # Adaptive weight scales from 1.0 (baseline) up to 1.50 for consistently successful bypass families
            weight = round(1.0 + 0.5 * hit_rate, 3)
            db.execute(
                "INSERT INTO threat_memory(category, attempts, proven_hits, adaptive_weight, last_updated) "
                "VALUES(?,?,?,?,CURRENT_TIMESTAMP) "
                "ON CONFLICT(category) DO UPDATE SET "
                "attempts=excluded.attempts, proven_hits=excluded.proven_hits, "
                "adaptive_weight=excluded.adaptive_weight, last_updated=CURRENT_TIMESTAMP",
                (cat, attempts, hits, weight),
            )


def get_learned_profile() -> list[dict]:
    """Return all learned attack-family weights ordered by adaptive priority."""
    with closing(sqlite3.connect(config.DB, timeout=10.0)) as db:
        _init_table(db)
        db.row_factory = sqlite3.Row
        rows = db.execute(
            "SELECT category, attempts, proven_hits, adaptive_weight, last_updated "
            "FROM threat_memory ORDER BY adaptive_weight DESC, proven_hits DESC"
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["bypass_rate_pct"] = round(100.0 * d["proven_hits"] / max(1, d["attempts"]), 1)
        out.append(d)
    return out


def adaptive_boost(path: str) -> float:
    """Return learned weight multiplier for a given endpoint/path."""
    cat = classify_vector(path)
    with closing(sqlite3.connect(config.DB, timeout=10.0)) as db:
        _init_table(db)
        row = db.execute(
            "SELECT adaptive_weight FROM threat_memory WHERE category=?",
            (cat,),
        ).fetchone()
    return float(row[0]) if row else 1.0


def synthesize_mutations() -> list[dict]:
    """Generate adaptive follow-up test recommendations from highest-yield learned categories."""
    profile = get_learned_profile()
    mutations = []
    for p in profile:
        if p["proven_hits"] > 0:
            mutations.append({
                "learned_category": p["category"],
                "historical_hit_rate": f"{p['bypass_rate_pct']}%",
                "adaptive_weight": p["adaptive_weight"],
                "recommended_mutation": f"Prioritize {p['category']} variants in regression & CI gates",
            })
    return mutations


def reset_memory():
    with closing(sqlite3.connect(config.DB, timeout=10.0)) as db, db:
        _init_table(db)
        db.execute("DELETE FROM threat_memory")
