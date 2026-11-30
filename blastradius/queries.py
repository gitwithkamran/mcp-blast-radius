"""The security questions, each one Cypher statement (or a UNION) run by Relate.

Each entry: (title, why-it-matters one-liner, cypher). Parameters: $scan (scan id),
$old/$new (diff), $server (blast radius), $sources/$sinks/$private/$exfil (capability roles).
"""
from __future__ import annotations

from .classify import DANGEROUS_SINK, EXFIL, PRIVATE_DATA, UNTRUSTED_INPUT

SCANS = """
MATCH (s:Scan)
OPTIONAL MATCH (s)-[:SAW]->(a:Agent)-[:CONFIGURES]->(srv:Server)
RETURN s.id AS scan, s.label AS label, s.mode AS mode, count(DISTINCT a) AS agents, count(DISTINCT srv) AS servers
ORDER BY scan
"""

LATEST = "MATCH (s:Scan) RETURN s.id AS id ORDER BY id DESC LIMIT 2"

# (1) every path Agent -> Server -> [Tool ->] shell_exec / secrets_env
PATHS = """
MATCH p = (:Scan {id: $scan})-[:SAW]->(a:Agent)-[:CONFIGURES|EXPOSES|GRANTS*1..3]->(c:Capability)
WHERE c.name IN $targets
WITH a, c, p, last(relationships(p)) AS g
RETURN a.name AS agent, c.name AS capability,
       reduce(s = '', n IN tail(nodes(p)) | s + CASE WHEN s = '' THEN '' ELSE ' -> ' END + n.name) AS path,
       g.evidence[0] AS evidence
ORDER BY agent, capability, path
"""

# (2) toxic combinations: untrusted input + dangerous sink, inside one server and across one agent
TOXIC = """
CALL {
  MATCH (s:Server {scan: $scan})-[:EXPOSES|GRANTS*1..2]->(c:Capability)
  WITH s, collect(DISTINCT c.name) AS caps
  WHERE any(x IN caps WHERE x IN $sources) AND any(x IN caps WHERE x IN $sinks)
  RETURN 'server' AS scope, s.agent + '/' + s.name AS subject,
         [x IN caps WHERE x IN $sources] AS untrusted_input, [x IN caps WHERE x IN $sinks] AS sinks,
         CASE WHEN any(x IN caps WHERE x IN $private) AND any(x IN caps WHERE x IN $exfil) THEN 'YES' ELSE 'no' END AS trifecta,
         [s.name] AS servers
  UNION
  MATCH (:Scan {id: $scan})-[:SAW]->(a:Agent)-[:CONFIGURES]->(s:Server)-[:EXPOSES|GRANTS*1..2]->(c:Capability)
  WITH a, collect(DISTINCT c.name) AS caps,
       collect(DISTINCT CASE WHEN c.name IN $sources OR c.name IN $sinks THEN s.name END) AS servers
  WHERE any(x IN caps WHERE x IN $sources) AND any(x IN caps WHERE x IN $sinks)
  RETURN 'agent' AS scope, a.name AS subject,
         [x IN caps WHERE x IN $sources] AS untrusted_input, [x IN caps WHERE x IN $sinks] AS sinks,
         CASE WHEN any(x IN caps WHERE x IN $private) AND any(x IN caps WHERE x IN $exfil) THEN 'YES' ELSE 'no' END AS trifecta,
         servers
}
RETURN scope, subject, untrusted_input, sinks, trifecta, servers
ORDER BY scope DESC, subject
"""

# (3) blast radius of one compromised server: its own reach + the agent pivot + credential lateral movement
BLAST = """
CALL {
  MATCH (s:Server {scan: $scan, name: $server})-[:EXPOSES|GRANTS*1..2]->(c:Capability)
  RETURN s.agent AS agent, '1 direct' AS hop, 'capability' AS kind, c.name AS reaches, c.severity AS severity,
         'its own tools/config' AS via
  UNION
  MATCH (s:Server {scan: $scan, name: $server})-[:SCOPED_TO|READS_ENV|SENDS_HEADER]->(r:Resource)
  RETURN s.agent AS agent, '1 direct' AS hop, r.kind AS kind, r.name AS reaches,
         CASE WHEN r.secret_like THEN 'high' ELSE 'info' END AS severity, 'server config' AS via
  UNION
  MATCH (s:Server {scan: $scan, name: $server})<-[:CONFIGURES]-(a:Agent)-[:CONFIGURES]->(o:Server)-[:EXPOSES|GRANTS*1..2]->(c:Capability)
  WHERE o <> s
  WITH a, c, collect(DISTINCT o.name) AS others
  RETURN a.name AS agent, '2 agent pivot' AS hop, 'capability' AS kind, c.name AS reaches, c.severity AS severity,
         'agent ' + a.name + ' -> ' + reduce(x = '', n IN others | x + CASE WHEN x = '' THEN '' ELSE ', ' END + n) AS via
  UNION
  MATCH (s:Server {scan: $scan, name: $server})-[:READS_ENV|SENDS_HEADER]->(e:Resource)<-[:READS_ENV|SENDS_HEADER]-(o:Server {scan: $scan})
  WHERE o <> s AND e.secret_like
  RETURN s.agent AS agent, '3 shared secret' AS hop, 'server' AS kind, o.agent + '/' + o.name AS reaches, 'high' AS severity,
         'same credential name ' + e.name AS via
}
RETURN agent, hop, kind, reaches, severity, via
ORDER BY hop, agent, kind, reaches
"""

# (4) credentials (env var / header NAMES) reused across servers
SHARED = """
MATCH (s:Server {scan: $scan})-[:READS_ENV|SENDS_HEADER]->(e:Resource)
WITH e, collect(DISTINCT s.agent + '/' + s.name) AS servers
WHERE size(servers) > 1
RETURN e.name AS credential_name, e.kind AS kind, e.secret_like AS secret_like, size(servers) AS n_servers, servers
ORDER BY n_servers DESC, credential_name
"""

# (5) tools with injection findings, and what else the same agent can do
INJECTIONS = """
MATCH (:Scan {id: $scan})-[:SAW]->(a:Agent)-[:CONFIGURES]->(s:Server)-[:EXPOSES]->(t:Tool)-[:HAS_FINDING]->(f:Finding)
OPTIONAL MATCH (a)-[:CONFIGURES]->(:Server)-[:EXPOSES|GRANTS*1..2]->(c:Capability)
WHERE c.name IN $sinks OR c.name = 'secrets_env'
RETURN a.name AS agent, s.name AS server, t.name AS tool, f.rule AS rule, f.severity AS severity,
       f.detail AS detail, collect(DISTINCT c.name) AS same_agent_can
ORDER BY agent, server, tool, rule
"""

# (6) what is new in $new that was not in $old (capabilities per agent/server, tools, findings)
DIFF = """
CALL {
  MATCH (:Scan {id: $new})-[:SAW]->(a:Agent)-[:CONFIGURES]->(s:Server)-[:EXPOSES|GRANTS*1..2]->(c:Capability)
  WITH DISTINCT a.name AS agent, s.name AS server, c.name AS item
  WHERE NOT EXISTS {
    MATCH (:Scan {id: $old})-[:SAW]->(:Agent {name: agent})-[:CONFIGURES]->(:Server {name: server})-[:EXPOSES|GRANTS*1..2]->(:Capability {name: item})
  }
  RETURN 'NEW capability' AS change, agent, server, item
  UNION
  MATCH (:Scan {id: $new})-[:SAW]->(a:Agent)-[:CONFIGURES]->(s:Server)-[:EXPOSES]->(t:Tool)
  WITH DISTINCT a.name AS agent, s.name AS server, t.name AS item
  WHERE NOT EXISTS {
    MATCH (:Scan {id: $old})-[:SAW]->(:Agent {name: agent})-[:CONFIGURES]->(:Server {name: server})-[:EXPOSES]->(:Tool {name: item})
  }
  RETURN 'NEW tool' AS change, agent, server, item
  UNION
  MATCH (:Scan {id: $new})-[:SAW]->(a:Agent)-[:CONFIGURES]->(s:Server)-[:EXPOSES]->(t:Tool)-[:HAS_FINDING]->(f:Finding)
  WITH DISTINCT a.name AS agent, s.name AS server, t.name + ': ' + f.rule AS item, t.name AS tool, f.rule AS rule
  WHERE NOT EXISTS {
    MATCH (:Scan {id: $old})-[:SAW]->(:Agent {name: agent})-[:CONFIGURES]->(:Server {name: server})-[:EXPOSES]->(:Tool {name: tool})-[:HAS_FINDING]->(:Finding {rule: rule})
  }
  RETURN 'NEW finding' AS change, agent, server, item
}
RETURN change, agent, server, item
ORDER BY change, agent, server, item
"""

ROLE_PARAMS = {"sources": UNTRUSTED_INPUT, "sinks": DANGEROUS_SINK, "private": PRIVATE_DATA, "exfil": EXFIL}

REPORTS = {
    "paths": ("Every path from an agent to shell execution or secrets",
              "Each row is a chain the agent can walk today; evidence = the classifier rule id and the text that created the last edge.",
              PATHS),
    "toxic": ("Toxic combinations (untrusted input + dangerous sink)",
              "Content fetched from the web/browser can steer the same agent (or server) into running commands or writing files; trifecta=YES adds private data + an exfiltration channel.",
              TOXIC),
    "blast": ("Blast radius of one server",
              "If this server is compromised or poisoned, the agent that loads it can be steered into everything below: its own reach, the agent's other servers, and servers sharing its credentials.",
              BLAST),
    "shared-creds": ("Credential names reused across servers",
                     "One leaked value unlocks every server listed; names only, values are never read into the graph.",
                     SHARED),
    "injections": ("Tools whose metadata looks like prompt injection",
                   "Tool descriptions are read by the model as instructions; same_agent_can shows what a successful injection could reach.",
                   INJECTIONS),
    "diff": ("New since the previous scan",
             "Capabilities, tools and findings that appeared between two scans: review these before trusting the update.",
             DIFF),
}
