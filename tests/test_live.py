"""Live mode: spawn a real stdio MCP server with the official SDK client and classify what it returns."""
import json
import sys
from pathlib import Path

from blastradius import queries
from blastradius.store import Store, build_scan

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "tiny_server.py"


def test_live_scan_lists_tools_and_classifies(tmp_path):
    cfg = {"mcpServers": {
        "tiny": {"command": sys.executable, "args": [str(FIXTURE)], "env": {"TINY_API_TOKEN": "live-secret-value-xyz"}},
        "broken": {"command": sys.executable, "args": ["-c", "import sys; sys.exit(3)"]},
    }}
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    scan = build_scan([{"name": "live-agent", "config": str(path)}], mode="live", timeout=30)
    servers = {s["name"]: s for s in scan["agents"][0]["servers"]}
    assert servers["tiny"]["tools_source"] == "live:stdio"
    assert {t["name"] for t in servers["tiny"]["tools"]} == {"run_command", "fetch"}
    assert servers["broken"]["tools_source"].startswith("unreachable")

    db = tmp_path / "g"
    with Store(str(db)) as st:
        sid = st.ingest(scan)
        rows = st.run(queries.TOXIC, scan=sid, **queries.ROLE_PARAMS)
    assert ("server", "live-agent/tiny") in {(r["scope"], r["subject"]) for r in rows}
    blob = "".join(p.read_text(encoding="utf-8", errors="replace") for p in db.rglob("*") if p.is_file())
    assert "live-secret-value-xyz" not in blob and "TINY_API_TOKEN" in blob


def test_stored_descriptions_cannot_smuggle_hidden_text(store):
    rows = store.run("MATCH (t:Tool {name: 'get_note', scan: '2026-11-30T09:00:00Z'}) RETURN t.description AS d")
    assert rows and all(r"\u{e0069}" in r["d"] for r in rows)
    from blastradius.findings import HIDDEN
    assert not any(HIDDEN.search(r["d"]) for r in rows)


def test_ask_through_relates_own_mcp_server(demo_db):
    import pytest
    from blastradius import mcp_bridge
    exe = mcp_bridge.find_relate()
    if not exe:
        pytest.skip("relate CLI binary not installed (optional; see README)")
    res = mcp_bridge.ask(exe, demo_db, "MATCH (t:Tool)-[:GRANTS]->(:Capability {name: 'shell_exec'}) "
                                       "RETURN DISTINCT t.server AS server, t.name AS tool")
    assert res["tools"] and "read_cypher" in res["tools"]
    assert res["rows"] == [{"server": "shell-runner", "tool": "run_command"}]
