"""Start a real demo API on a spare port, isolated from your own data."""
import os, socket, subprocess, sys, tempfile, time, pathlib
import pytest

with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    PORT = s.getsockname()[1]
TMP = tempfile.mkdtemp()
os.environ.update(LACUNAX_TARGET=f"http://127.0.0.1:{PORT}", LACUNAX_DB=f"{TMP}/e.db",
                  LACUNAX_PATCH=f"{TMP}/patches.json", ANTHROPIC_API_KEY="")

@pytest.fixture(scope="session", autouse=True)
def server():
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "demo.target_api:app", "--port", str(PORT)],
                         cwd=pathlib.Path(__file__).parent.parent)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", PORT), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield
    p.terminate()
    p.wait()
