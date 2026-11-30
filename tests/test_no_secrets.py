"""The store must never contain an env/header VALUE or a redacted argument: names only."""
import json
from pathlib import Path

from blastradius.store import Store, build_scan

ROOT = Path(__file__).resolve().parent.parent
MARKER = "fake-demo-value-DO-NOT-STORE"


def _all_store_bytes(db: str) -> str:
    return "\n".join(p.read_bytes().decode("utf-8", "replace") for p in Path(db).rglob("*") if p.is_file())


def test_demo_configs_really_contain_values(demo_db):
    # sanity: the test would be meaningless if the input had no values
    assert MARKER in (ROOT / "demo" / "v2" / "claude_code.mcp.json").read_text(encoding="utf-8")


def test_demo_store_has_no_env_values(demo_db):
    blob = _all_store_bytes(demo_db)
    assert "GITHUB_TOKEN" in blob  # names are kept ...
    assert MARKER not in blob      # ... values never are


def test_committed_demo_store_has_no_env_values():
    committed = ROOT / "demo-graph"
    if committed.exists():
        assert MARKER not in _all_store_bytes(str(committed))


def test_arbitrary_secrets_never_reach_the_graph(tmp_path):
    secrets = ["ghp_" + "REALLOOKINGTOKEN000000000000", "sk-" + "proj-abcdefghijklmnop", "hunter2-password",
               "AKIA" + "ABCDEFGHIJKLMNOP", "Bearer " + "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiJ4In0.sig", "pg-secret-pw"]
    cfg = {"mcpServers": {
        "a": {"command": "node", "args": ["srv.js", "--api-key", secrets[1], f"--password={secrets[2]}", secrets[3]],
              "env": {"GITHUB_TOKEN": secrets[0], "PLAIN": "not-a-secret-but-still-a-value"}},
        "b": {"url": f"https://u:{secrets[5]}@h.example.com/mcp", "headers": {"Authorization": secrets[4]}},
    }}
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    scan = build_scan([{"name": "agent", "config": str(path)}], mode="offline")
    in_memory = json.dumps(scan)
    db = tmp_path / "g"
    with Store(str(db)) as st:
        st.ingest(scan)
    stored = _all_store_bytes(str(db))
    for s in secrets + ["not-a-secret-but-still-a-value"]:
        assert s not in in_memory, s
        assert s not in stored, s
    assert "GITHUB_TOKEN" in stored and "Authorization" in stored


def test_committed_store_opens_read_only_from_a_clean_checkout(tmp_path):
    """Judges query demo-graph/ straight from git: copy ONLY tracked files and open read-only."""
    import shutil
    import subprocess

    import pytest
    try:
        files = subprocess.run(["git", "ls-files", "demo-graph"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    if not files:
        pytest.skip("demo-graph not committed yet")
    for f in files:
        dst = tmp_path / f
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / f, dst)
    with Store(str(tmp_path / "demo-graph"), read_only=True) as st:
        assert st.run("MATCH (s:Scan) RETURN count(s) AS n")[0]["n"] == 2
