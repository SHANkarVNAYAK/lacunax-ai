"""5. Evidence store: SQLite with tamper-evident SHA-256 hash chain and run metrics."""
import hashlib
import sqlite3
from contextlib import closing
from . import config


def _init_tables(db):
    db.execute(
        "CREATE TABLE IF NOT EXISTS evidence("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "ts DATETIME DEFAULT CURRENT_TIMESTAMP,"
        "run TEXT, request TEXT, status INTEGER, duration_ms REAL,"
        "response TEXT, label TEXT, prev_sha256 TEXT, sha256 TEXT)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS runs("
        "run_id TEXT PRIMARY KEY,"
        "ts DATETIME DEFAULT CURRENT_TIMESTAMP,"
        "patch_level INTEGER,"
        "proven_count INTEGER,"
        "inferred_count INTEGER,"
        "disproven_count INTEGER,"
        "duration_ms REAL)"
    )


def save(run_id: str, ev: dict) -> str:
    with closing(sqlite3.connect(config.DB, timeout=10.0)) as db, db:
        _init_tables(db)
        row = db.execute("SELECT sha256 FROM evidence ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = row[0] if row else "0" * 64
        payload = f"{prev_hash}|{ev['request']}|{ev['status']}|{ev['response']}"
        digest = hashlib.sha256(payload.encode()).hexdigest()
        db.execute(
            "INSERT INTO evidence(run,request,status,duration_ms,response,label,prev_sha256,sha256) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (
                run_id,
                ev["request"],
                ev["status"],
                ev.get("duration_ms", 0.0),
                ev["response"],
                ev["label"],
                prev_hash,
                digest,
            ),
        )
    return digest


def save_run(run_id: str, patch_level: int, proven: int, inferred: int, disproven: int, duration_ms: float):
    with closing(sqlite3.connect(config.DB)) as db, db:
        _init_tables(db)
        db.execute(
            "INSERT OR REPLACE INTO runs(run_id,patch_level,proven_count,inferred_count,disproven_count,duration_ms) "
            "VALUES(?,?,?,?,?,?)",
            (run_id, patch_level, proven, inferred, disproven, duration_ms),
        )


def list_runs(limit: int = 20) -> list[dict]:
    with closing(sqlite3.connect(config.DB)) as db:
        _init_tables(db)
        db.row_factory = sqlite3.Row
        rows = db.execute("SELECT * FROM runs ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def verify_chain() -> tuple[bool, int]:
    """Verify the SHA-256 hash chain across all stored evidence rows."""
    with closing(sqlite3.connect(config.DB)) as db:
        _init_tables(db)
        rows = db.execute(
            "SELECT request, status, response, prev_sha256, sha256 FROM evidence ORDER BY id ASC"
        ).fetchall()
    expected_prev = "0" * 64
    for req, status, resp, prev_h, sha in rows:
        if prev_h != expected_prev:
            return False, len(rows)
        expected_sha = hashlib.sha256(f"{prev_h}|{req}|{status}|{resp}".encode()).hexdigest()
        if sha != expected_sha:
            return False, len(rows)
        expected_prev = sha
    return True, len(rows)
