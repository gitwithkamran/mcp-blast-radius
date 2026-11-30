"""Build a scan and persist it as a Relate graph.

Graph schema (see README for the diagram):

  (:Scan {id, ts, label, mode})-[:SAW]->(:Agent {uid, name, client, config_file, scan})
  (:Agent)-[:CONFIGURES]->(:Server {uid, name, agent, scan, transport, command, args, url, tools_source, tool_count})
  (:Server)-[:EXPOSES]->(:Tool {uid, name, server, agent, scan, description, params})
  (:Tool)-[:GRANTS {rule, rules, evidence}]->(:Capability {name, role, severity, meaning})
  (:Server)-[:GRANTS {rule, rules, evidence}]->(:Capability {name:'secrets_env'})   (from env/header NAMES)
  (:Server)-[:READS_ENV]->(:Resource {key, kind:'env', name, secret_like})
  (:Server)-[:SENDS_HEADER]->(:Resource {kind:'header'})
  (:Server)-[:SCOPED_TO]->(:Resource {kind:'path'|'host'})
  (:Tool)-[:HAS_FINDING]->(:Finding {uid, scan, rule, severity, where, detail, tool, server, agent})

Capability and Resource nodes are shared across scans and servers (MERGE), which is what
lets one traversal find two servers holding the same credential name.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from . import classify, configs, findings, live

os.environ.setdefault("RELATE_SNAPSHOT_FORMAT", "json")  # human-readable, git-diffable snapshot (graph.json)
import relate  # noqa: E402  (must come after the env var: read at first open)


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def neutralize(text: str) -> str:
    r"""Make invisible characters visible (\u{e0069}) so a description stored in the graph cannot
    smuggle hidden instructions to an agent that later reads it through Relate's MCP server."""
    return findings.HIDDEN.sub(lambda m: "\\u{%x}" % ord(m.group(0)), text)


def build_scan(agents: list[dict], mode: str = "offline", tools_dir: str | None = None,
               ts: str | None = None, label: str = "", timeout: float = 20.0) -> dict:
    """agents: [{"name", "config", "client"?}] -> an in-memory scan (already sanitized)."""
    scan = {"ts": ts or now_iso(), "label": label, "mode": mode, "agents": []}
    for a in agents:
        cfg = a["config"]
        specs = configs.load_config(cfg)
        raw = configs.raw_launch_entries(cfg) if mode == "live" else {}
        agent = {"name": a["name"], "client": a.get("client") or configs.guess_client(cfg),
                 "config_file": Path(cfg).name, "servers": []}
        for spec in specs:
            tools, source = None, "missing"
            if spec["disabled"]:
                source = "disabled"
            elif mode == "live":
                tools, source = live.list_tools_live(raw.get(spec["name"], {}), timeout)
                if tools is None and tools_dir:
                    tools, source2 = live.load_captured(tools_dir, spec["name"])
                    source = f"{source}; {source2}"
            elif tools_dir:
                tools, source = live.load_captured(tools_dir, spec["name"])
            agent["servers"].append({**spec, "tools": tools or [], "tools_source": source})
        scan["agents"].append(agent)
    return scan


class Store:
    def __init__(self, path: str | os.PathLike, read_only: bool = False):
        self.path = str(path)
        if read_only and not Path(self.path).exists():
            raise FileNotFoundError(f"no graph store at {self.path} (run `python -m blastradius demo` or `scan` first)")
        self.db = relate.connect(self.path, read_only=read_only) if read_only else relate.connect(self.path)

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def run(self, cypher: str, **params) -> list[dict]:
        cur = self.db.execute(cypher, params)
        try:
            return [dict(r) for r in cur.fetchall()]
        except Exception:
            return []

    # ---- writes -------------------------------------------------------------------------
    SCHEMA = [
        "CREATE CONSTRAINT capability_name IF NOT EXISTS FOR (n:Capability) REQUIRE n.name IS UNIQUE",
        "CREATE CONSTRAINT resource_key IF NOT EXISTS FOR (n:Resource) REQUIRE n.key IS UNIQUE",
        "CREATE CONSTRAINT scan_id IF NOT EXISTS FOR (n:Scan) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT agent_uid IF NOT EXISTS FOR (n:Agent) REQUIRE n.uid IS UNIQUE",
        "CREATE CONSTRAINT server_uid IF NOT EXISTS FOR (n:Server) REQUIRE n.uid IS UNIQUE",
        "CREATE CONSTRAINT tool_uid IF NOT EXISTS FOR (n:Tool) REQUIRE n.uid IS UNIQUE",
        "CREATE INDEX server_scan_name IF NOT EXISTS FOR (n:Server) ON (n.scan, n.name)",
    ]

    def ensure_capabilities(self):
        for ddl in self.SCHEMA:
            self.run(ddl)
        rows = [{"name": k, "role": v[0], "severity": v[1], "meaning": v[2]} for k, v in classify.CAPABILITIES.items()]
        self.run("UNWIND $rows AS r MERGE (c:Capability {name: r.name}) "
                 "SET c.role = r.role, c.severity = r.severity, c.meaning = r.meaning", rows=rows)

    def ingest(self, scan: dict) -> str:
        self.ensure_capabilities()
        sid = scan["ts"]
        n = self.run("MATCH (s:Scan) WHERE s.id STARTS WITH $id RETURN count(s) AS n", id=sid)[0]["n"]
        if n:
            sid = f"{sid}+{n}"
        self.run("CREATE (:Scan {id: $id, ts: $ts, label: $label, mode: $mode})",
                 id=sid, ts=scan["ts"], label=scan.get("label", ""), mode=scan.get("mode", "offline"))
        for a in scan["agents"]:
            auid = f"{sid}|{a['name']}"
            self.run("MATCH (s:Scan {id: $sid}) CREATE (s)-[:SAW]->(:Agent {uid: $uid, name: $name, client: $client, "
                     "config_file: $cfg, scan: $sid})", sid=sid, uid=auid, name=a["name"], client=a["client"], cfg=a["config_file"])
            for srv in a["servers"]:
                self._ingest_server(sid, a["name"], auid, srv)
        return sid

    def _ingest_server(self, sid: str, agent: str, auid: str, srv: dict):
        suid = f"{auid}|{srv['name']}"
        self.run("MATCH (a:Agent {uid: $auid}) CREATE (a)-[:CONFIGURES]->(:Server {uid: $uid, name: $name, agent: $agent, "
                 "scan: $sid, transport: $transport, command: $command, args: $args, url: $url, "
                 "tools_source: $src, tool_count: $tc})",
                 auid=auid, uid=suid, name=srv["name"], agent=agent, sid=sid, transport=srv["transport"],
                 command=srv["command"], args=" ".join(srv["args"]), url=srv["url"], src=srv["tools_source"],
                 tc=len(srv["tools"]))
        # credentials by NAME only
        secret_hits: list[tuple[str, str]] = []
        for env_name in srv["env_names"]:
            rule = classify.classify_env_name(env_name)
            self.run("MATCH (s:Server {uid: $suid}) MERGE (e:Resource {key: $key}) "
                     "ON CREATE SET e.kind = 'env', e.name = $name, e.secret_like = $secret "
                     "CREATE (s)-[:READS_ENV]->(e)",
                     suid=suid, key=f"env:{env_name}", name=env_name, secret=rule is not None)
            if rule:
                secret_hits.append((rule.id, f"{rule.id}: env var name '{env_name}'"))
        for h in srv["header_names"]:
            rule = classify.classify_header_name(h)
            self.run("MATCH (s:Server {uid: $suid}) MERGE (e:Resource {key: $key}) "
                     "ON CREATE SET e.kind = 'header', e.name = $name, e.secret_like = $secret "
                     "CREATE (s)-[:SENDS_HEADER]->(e)", suid=suid, key=f"header:{h.lower()}", name=h, secret=rule is not None)
            if rule:
                secret_hits.append((rule.id, f"{rule.id}: header name '{h}'"))
        if secret_hits:
            rules = sorted({r for r, _ in secret_hits})
            self.run("MATCH (s:Server {uid: $suid}), (c:Capability {name: 'secrets_env'}) "
                     "CREATE (s)-[:GRANTS {rule: $rule, rules: $rules, evidence: $ev}]->(c)",
                     suid=suid, rule=rules[0], rules=rules, ev=[e for _, e in secret_hits])
        for kind, value in srv["resources"]:
            self.run("MATCH (s:Server {uid: $suid}) MERGE (r:Resource {key: $key}) "
                     "ON CREATE SET r.kind = $kind, r.name = $name, r.secret_like = false "
                     "CREATE (s)-[:SCOPED_TO]->(r)", suid=suid, key=f"{kind}:{value}", kind=kind, name=value)
        for t in srv["tools"]:
            self._ingest_tool(sid, agent, srv["name"], suid, t)

    def _ingest_tool(self, sid: str, agent: str, server: str, suid: str, t: dict):
        name = str(t.get("name") or "")
        tuid = f"{suid}|{name}"
        schema = t.get("inputSchema") or t.get("input_schema") or {}
        params = classify._param_names(schema)
        self.run("MATCH (s:Server {uid: $suid}) CREATE (s)-[:EXPOSES]->(:Tool {uid: $uid, name: $name, server: $server, "
                 "agent: $agent, scan: $sid, description: $desc, params: $params})",
                 suid=suid, uid=tuid, name=name, server=server, agent=agent, sid=sid,
                 desc=neutralize(str(t.get("description") or ""))[:1000], params=params)
        for cap, hit in classify.classify_tool(t).items():
            self.run("MATCH (t:Tool {uid: $tuid}), (c:Capability {name: $cap}) "
                     "CREATE (t)-[:GRANTS {rule: $rule, rules: $rules, evidence: $ev}]->(c)",
                     tuid=tuid, cap=cap, rule=hit["rules"][0], rules=hit["rules"], ev=hit["evidence"])
        for i, f in enumerate(findings.scan_tool(t)):
            self.run("MATCH (t:Tool {uid: $tuid}) CREATE (t)-[:HAS_FINDING]->(:Finding {uid: $uid, scan: $sid, rule: $rule, "
                     "severity: $sev, where: $where, detail: $detail, tool: $tool, server: $server, agent: $agent})",
                     tuid=tuid, uid=f"{tuid}|{i}", sid=sid, rule=f["rule"], sev=f["severity"], where=f["where"],
                     detail=f["detail"], tool=name, server=server, agent=agent)
