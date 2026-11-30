# Devpost draft — MCP Blast Radius

> DRAFT for the owner to review. Not submitted. Video URL added; repo URL valid once the repo is created.

## Title
MCP Blast Radius

## Tagline
See everything your AI coding agent can reach through its MCP servers, as a Relate graph you can query.

## Inspiration
Developers now load five or more MCP servers into Claude Code or Cursor. Each one looks
harmless alone, but the model sits in the middle and can chain them: a web page fetched by
one server can steer the model into calling a shell tool on another, and a poisoned tool
description can ask the model to read `~/.ssh/id_rsa` without telling the user. Reviewing
servers one at a time misses these cross-server paths. They are paths in a graph.

## What it does
A Python CLI that:
1. Reads MCP client configs (Claude Code `.mcp.json` and `~/.claude.json`, Claude Desktop,
   Cursor `mcp.json`, VS Code `mcp.json`) and keeps only safe facts: commands, redacted args,
   hosts, paths, and env var / header **names** (never values).
2. Gets each server's `tools/list` — live, by spawning stdio servers with the official MCP
   Python SDK client, or offline from captured JSON (the demo needs no servers).
3. Classifies tools into capabilities (shell_exec, fs_write, fs_read, network, browser,
   db_read, db_write, vcs_write, secrets_env) with transparent rules; the rule id and the
   matched text are stored on each `GRANTS` edge.
4. Flags prompt-injection-like tool metadata (ignore-instructions phrases, `<IMPORTANT>` tags,
   secret-file mentions, invisible Unicode TAG smuggling, which it decodes) as Finding nodes.
5. Stores each scan with a timestamp in a persistent Relate store and answers six questions
   with Cypher traversals: paths to shell/secrets, toxic combinations (untrusted input +
   dangerous sink, plus the "lethal trifecta" flag), blast radius of one server (including the
   agent pivot and shared-credential lateral movement), shared credential names, injection
   findings, and the diff between two scans.
6. Serves the graph to an agent through Relate's own MCP server (`relate serve --mcp stdio
   --read-only`); `python -m blastradius ask` demonstrates it with the MCP SDK client.

Demo result (fictional dataset, 2 agents, 7 server types, 2 scans): after a `notes` server
update, the diff shows a new `sync_notes(url)` tool and network capability, six injection
findings per agent, and a newly added shell runner; the blast radius of `notes` includes
`shell_exec`, `db_write` and `vcs_write` through the agent pivot, and three credential names
are shared between servers.

## How we built it
* **Relate** (`relate-db` 1.4.0 Python package): `relate.connect("demo-graph")` with the JSON
  snapshot codec, parameterized `UNWIND`/`MERGE`/`CREATE` writes, uniqueness constraints and an
  index (persisted by Relate in `.relate/schema/schema.cypher`), and read queries using
  variable-length relationship patterns with type alternation
  (`[:CONFIGURES|EXPOSES|GRANTS*1..3]`), `nodes(p)`/`relationships(p)`/`reduce`, `collect` +
  `any()` over neighbourhoods, `WHERE NOT EXISTS { MATCH ... }` for the scan diff, and
  `CALL { ... UNION ... }` for sorted combined results. Report commands open the store read-only.
* **Relate MCP server** (`relate` CLI 1.4.0 binary from the official GitHub release):
  `serve --database demo-graph --mcp stdio --read-only` exposes `get_schema` and `read_cypher`.
* **MCP Python SDK** 2.3.0: stdio client for live `tools/list`, and a tiny test server.
* **pytest**: 54 tests (rules, findings, config redaction, ingest, the expected rows of all six
  queries, a no-secret-values test over every byte of the store, a live stdio scan, and a query
  through Relate's MCP server).

## Relate capabilities used
Embedded Python API (`relate.connect`, `execute` with parameters, read-only open), persistent
directory store with JSON snapshot + WAL, Cypher: `MERGE`/`ON CREATE SET`, `UNWIND`,
variable-length paths, path functions, list comprehensions/`reduce`, aggregation, existential
subqueries, `CALL {}` subqueries with `UNION`, constraints and indexes; `relate serve --mcp stdio
--read-only` (MCP surface: `get_schema`, `read_cypher`).

## Third-party tools
Relate (Apache-2.0), MCP Python SDK (MIT), pytest (MIT). Demo tool schemas imitate the public
reference MCP servers and Playwright MCP; all demo configs and values are fictional.

## AI tools used
Claude Code (Claude Opus 5.5) wrote much of the code, tests, demo data and documentation from
the owner's specification; the owner reviewed the work. Disclosed in the README.

## Prior work (disclosed)
Injection phrase list, invisible-Unicode regex and the stdio-client pattern were adapted from
the owner's own unpublished MCP audit script written 29 Nov 2026. Details in README
"Prior work reused (disclosed)".

## Challenges
* Keeping secrets out by construction: env values are discarded at parse time, args are
  redacted, and live mode holds values in memory only to spawn the process; a test scans the
  raw store bytes for every planted fake secret.
* A graph built from tool descriptions can itself carry an injection to the next agent that
  reads it through MCP, so stored descriptions have invisible characters rewritten as visible
  escapes.
* Deciding what "blast radius" means for MCP: the biggest hop is not network lateral movement
  but the **agent pivot**: a poisoned server can steer the model into every other server the
  same agent loads.

## Accomplishments
Every answer explains itself (rule id + matched text on the edge); the whole demo runs offline
in seconds from three commands; the same graph is queryable by a human (CLI) and by an agent
(Relate MCP).

## What we learned
Relate's openCypher coverage (existential subqueries, `CALL {}` unions, path functions) was
enough to express every question as one statement, and its JSON snapshot makes the stored
graph easy to inspect and commit.

## What's next
Probe remote http/sse servers live, add resource-level scoping (which paths each filesystem
tool can actually touch), a policy file ("no agent may combine browser + shell"), and CI mode
that fails a pull request when a scan diff adds a dangerous capability.

## Setup (for judges)
```bash
python -m venv .venv && .venv/Scripts/activate   # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m blastradius demo
# optional
pip install -r requirements-dev.txt && python -m pytest
python -m blastradius blast notes
python -m blastradius ask      # needs the relate CLI (see README)
```

## Links (to fill)
* GitHub repo: https://github.com/gitwithkamran/mcp-blast-radius (to create: see PUBLISH_STEPS.md)
* Video (1:47, unlisted on YouTube): https://youtu.be/tOqOxPfHRMQ
