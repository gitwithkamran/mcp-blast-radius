"""Command line: python -m blastradius <command>."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

from . import configs, queries
from .store import Store, build_scan

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"
DEFAULT_DB = os.environ.get("BLASTRADIUS_DB", str(ROOT / "demo-graph"))
MAX_CELL = 70


# ---- output -------------------------------------------------------------------------------
def _cell(v) -> str:
    if isinstance(v, list):
        v = ", ".join(sorted(str(x) for x in v))
    elif isinstance(v, bool):
        v = "yes" if v else "no"
    s = "" if v is None else str(v)
    s = s.replace("\n", " ")
    return s if len(s) <= MAX_CELL else s[: MAX_CELL - 3] + "..."


def print_table(rows: list[dict], columns: list[str] | None = None, out=None):
    out = out or sys.stdout
    if not rows:
        print("  (no rows)", file=out)
        return
    cols = columns or list(rows[0].keys())
    cells = [[_cell(r.get(c)) for c in cols] for r in rows]
    widths = [max(len(c), *(len(row[i]) for row in cells)) for i, c in enumerate(cols)]
    line = "  ".join(c.ljust(w) for c, w in zip(cols, widths))
    print(line, file=out)
    print("  ".join("-" * w for w in widths), file=out)
    for row in cells:
        print("  ".join(v.ljust(w) for v, w in zip(row, widths)), file=out)


def report(store: Store, name: str, out=None, **params) -> list[dict]:
    out = out or sys.stdout
    title, why, cypher = queries.REPORTS[name]
    rows = store.run(cypher, **{**queries.ROLE_PARAMS, **params})
    print(f"\n== {title} ==", file=out)
    print_table(rows, out=out)
    print(f"WHY: {why}", file=out)
    return rows


def latest_scans(store: Store) -> list[str]:
    return [r["id"] for r in store.run(queries.LATEST)]


def pick_scan(store: Store, scan: str | None) -> str:
    if scan:
        return scan
    ids = latest_scans(store)
    if not ids:
        sys.exit("No scans in this store yet. Run `python -m blastradius demo` or `python -m blastradius scan ...`.")
    return ids[0]


# ---- commands -----------------------------------------------------------------------------
DEMO_SCANS = [
    ("2026-11-20T09:00:00Z", "baseline", "v1"),
    ("2026-11-30T09:00:00Z", "after notes-server update", "v2"),
]
DEMO_AGENTS = [("claude-code@dev-laptop", "claude_code.mcp.json", "claude-code"),
               ("cursor@dev-laptop", "cursor_mcp.json", "cursor")]


def _force_rmtree(path: str) -> None:
    """rmtree that also works on Windows when a store folder carries the read-only attribute."""
    import stat

    def clear_and_retry(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=clear_and_retry)
    else:  # pragma: no cover
        shutil.rmtree(path, onerror=clear_and_retry)


def build_demo(db: str) -> list[str]:
    if Path(db).exists():
        _force_rmtree(db)
    ids = []
    with Store(db) as st:
        for ts, label, ver in DEMO_SCANS:
            agents = [{"name": n, "config": str(DEMO / ver / f), "client": c} for n, f, c in DEMO_AGENTS]
            scan = build_scan(agents, mode="offline", tools_dir=str(DEMO / ver / "tools"), ts=ts, label=label)
            ids.append(st.ingest(scan))
    return ids


def cmd_demo(a):
    if not a.no_rebuild:
        ids = build_demo(a.db)
        shown = os.path.relpath(a.db) if not os.path.relpath(a.db).startswith("..") else a.db
        print(f"Built demo graph at {shown} from FICTIONAL configs in demo/ (scans: {', '.join(ids)})")
    with Store(a.db) as st:
        new, old = latest_scans(st)[:2]
        print_scans(st)
        report(st, "paths", scan=new, targets=["shell_exec", "secrets_env"])
        report(st, "toxic", scan=new)
        report(st, "blast", scan=new, server="notes")
        report(st, "shared-creds", scan=new)
        report(st, "injections", scan=new)
        report(st, "diff", old=old, new=new)


def print_scans(st: Store):
    print("\n== Scans in this store ==")
    print_table(st.run(queries.SCANS))


def cmd_scan(a):
    agents = []
    for spec in a.agent or []:
        if "=" not in spec:
            sys.exit(f"--agent wants NAME=PATH, got {spec!r}")
        name, path = spec.split("=", 1)
        agents.append({"name": name, "config": path})
    if a.auto:
        for client, path in configs.default_config_locations():
            agents.append({"name": f"{client}:{path.name}", "config": str(path), "client": client})
    if not agents:
        sys.exit("Nothing to scan: pass --agent NAME=CONFIG.json (repeatable) or --auto")
    scan = build_scan(agents, mode="live" if a.live else "offline", tools_dir=a.tools_dir, ts=a.at, label=a.label or "",
                      timeout=a.timeout)
    with Store(a.db) as st:
        sid = st.ingest(scan)
    total = sum(len(s["tools"]) for ag in scan["agents"] for s in ag["servers"])
    print(f"Stored scan {sid} in {a.db}: {len(scan['agents'])} agent(s), "
          f"{sum(len(ag['servers']) for ag in scan['agents'])} server(s), {total} tool(s)")
    rows = [{"agent": ag["name"], "server": s["name"], "transport": s["transport"], "tools": len(s["tools"]),
             "tools_source": s["tools_source"], "env_names": s["env_names"]} for ag in scan["agents"] for s in ag["servers"]]
    print_table(rows)


def cmd_report(a):
    with Store(a.db, read_only=True) as st:
        if a.cmd == "scans":
            print_scans(st)
            return
        if a.cmd == "diff":
            ids = latest_scans(st)
            new = a.new or (ids[0] if ids else None)
            old = a.old or (ids[1] if len(ids) > 1 else None)
            if not (new and old):
                sys.exit("diff needs two scans in the store")
            report(st, "diff", old=old, new=new)
            return
        scan = pick_scan(st, a.scan)
        if a.cmd == "paths":
            report(st, "paths", scan=scan, targets=a.target or ["shell_exec", "secrets_env"])
        elif a.cmd == "blast":
            report(st, "blast", scan=scan, server=a.server)
        else:
            report(st, a.cmd, scan=scan)


def cmd_cypher(a):
    with Store(a.db, read_only=True) as st:
        params = json.loads(a.params) if a.params else {}
        print_table(st.run(a.query, **params))


ASK_DEFAULT = ("MATCH (a:Agent)-[:CONFIGURES]->(s:Server)-[:EXPOSES]->(t:Tool)-[:HAS_FINDING]->(f:Finding) "
               "WHERE a.scan = $scan RETURN DISTINCT a.name AS agent, s.name AS server, t.name AS tool, f.rule AS rule "
               "ORDER BY agent, tool, rule LIMIT 20")


def cmd_ask(a):
    from . import mcp_bridge
    exe = mcp_bridge.find_relate(a.relate)
    if not exe:
        sys.exit("relate CLI not found: pass --relate PATH, set RELATE_BIN, or put the binary in .tools/ (see README)")
    params = json.loads(a.params) if a.params else {}
    if a.query is None:
        with Store(a.db, read_only=True) as st:
            params.setdefault("scan", pick_scan(st, None))
    res = mcp_bridge.ask(exe, a.db, a.query or ASK_DEFAULT, params)
    print(f"Asked through Relate's MCP server ({res['server']}, tools: {', '.join(res['tools'])}) via read_cypher:")
    if res["error"]:
        print("ERROR:", res["error"])
    print_table(res["rows"], res["columns"] or None)


def cmd_mcp_config(a):
    from . import mcp_bridge
    db = str(Path(a.db).resolve())
    exe = mcp_bridge.find_relate(a.relate) or "relate"
    cfg = {"mcpServers": {"blast-radius-graph": {"command": exe,
                                                 "args": ["serve", "--database", db, "--mcp", "stdio", "--read-only"]}}}
    print(json.dumps(cfg, indent=2, ensure_ascii=False))


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog="python -m blastradius",
                                description="Map what AI coding agents can reach through their MCP servers, as a Relate graph.")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="build the demo graph from the fictional dataset and print every report")
    d.add_argument("--db", default=DEFAULT_DB)
    d.add_argument("--no-rebuild", action="store_true", help="query the existing demo store without rebuilding it")
    d.set_defaults(fn=cmd_demo)

    s = sub.add_parser("scan", help="ingest MCP client configs into a graph store")
    s.add_argument("--agent", action="append", metavar="NAME=CONFIG.json", help="agent name and its MCP config (repeatable)")
    s.add_argument("--auto", action="store_true", help="also scan well-known config locations on this machine")
    s.add_argument("--live", action="store_true", help="spawn stdio servers with the MCP SDK client and call tools/list")
    s.add_argument("--tools-dir", help="offline mode: folder of captured <server>.json tools/list results")
    s.add_argument("--db", default="scans-graph")
    s.add_argument("--label", default="")
    s.add_argument("--at", help="scan timestamp (ISO-8601, default: now)")
    s.add_argument("--timeout", type=float, default=20.0)
    s.set_defaults(fn=cmd_scan)

    for name, helptext in [("paths", "(1) agent -> shell_exec / secrets paths"),
                           ("toxic", "(2) untrusted input + dangerous sink combinations"),
                           ("blast", "(3) blast radius of one server"),
                           ("shared-creds", "(4) credential names reused across servers"),
                           ("injections", "(5) tools with prompt-injection-like metadata"),
                           ("diff", "(6) what is new since the previous scan"),
                           ("scans", "list stored scans")]:
        r = sub.add_parser(name, help=helptext)
        r.add_argument("--db", default=DEFAULT_DB)
        r.add_argument("--scan", help="scan id (default: latest)")
        if name == "paths":
            r.add_argument("--target", action="append", help="capability to reach (repeatable; default shell_exec, secrets_env)")
        if name == "blast":
            r.add_argument("server", help="server name, e.g. notes")
        if name == "diff":
            r.add_argument("--old")
            r.add_argument("--new")
        r.set_defaults(fn=cmd_report)

    c = sub.add_parser("cypher", help="run any read query against the store")
    c.add_argument("query")
    c.add_argument("--params", help="JSON object of parameters")
    c.add_argument("--db", default=DEFAULT_DB)
    c.set_defaults(fn=cmd_cypher)

    k = sub.add_parser("ask", help="query the graph through Relate's own MCP server (read_cypher), as an agent would")
    k.add_argument("query", nargs="?", help="Cypher (default: injection findings in the latest scan)")
    k.add_argument("--params", help="JSON object of parameters")
    k.add_argument("--db", default=DEFAULT_DB)
    k.add_argument("--relate", help="path to the relate CLI binary")
    k.set_defaults(fn=cmd_ask)

    m = sub.add_parser("mcp-config", help="print an MCP host config that serves this graph through Relate's MCP server")
    m.add_argument("--db", default=DEFAULT_DB)
    m.add_argument("--relate", help="path to the relate CLI binary (default: relate on PATH)")
    m.set_defaults(fn=cmd_mcp_config)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
