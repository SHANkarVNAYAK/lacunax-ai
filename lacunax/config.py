"""Settings. The target must be on this machine."""
import os, pathlib
from urllib.parse import urlparse

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = os.getenv("LACUNAX_TARGET", "http://127.0.0.1:8000")
DB = os.getenv("LACUNAX_DB", str(ROOT / "evidence.db"))
PATCH_FILE = pathlib.Path(os.getenv("LACUNAX_PATCH", str(ROOT / "demo" / "patches.json")))
LOOPBACK = {"127.0.0.1", "localhost"}
ATTACKER = "tok-alice"                      # demo user who owns account 1001
MINE, VICTIM, VICTIM_NAME = 1001, 1002, "bob"


def ensure_loopback(url: str) -> str:
    """Block SSRF by enforcing loopback-only target URLs."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in LOOPBACK:
        raise PermissionError(f"target must be a loopback address: {url}")
    return url
