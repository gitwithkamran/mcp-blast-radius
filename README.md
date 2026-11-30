# MCP Blast Radius

**What can your AI coding agent actually reach?** MCP Blast Radius reads the MCP server
configs of your agents (Claude Code, Claude Desktop, Cursor, VS Code), lists every
server's tools, classifies them into capabilities with transparent rules, and stores
the whole picture as a persistent [Relate](https://github.com/relatedb/relate) graph.
Security questions then become graph traversals: *which agent can reach a shell?*,
*which server mixes web input with file writes?*, *if the `notes` server is poisoned,
what else falls with it?*, *which token is shared by three servers?*, *what changed
since last week's scan?*

Built for the **Relate by Neo4j hackathon** (Nov-Dec 2026).

## The problem

An MCP-enabled agent is only as safe as the union of everything its servers can do.
Each server looks harmless alone: a notes app, a fetcher, a filesystem server. But the
model sits in the middle and can chain them: a web page fetched by one server can tell
the model to call `run_command` on another, and a poisoned tool description (tool
poisoning) can ask the model to read `~/.ssh/id_rsa` and send it somewhere. Reviewing
one server at a time misses these cross-server paths. They are **paths in a graph**,
so we put them in a graph database.

**Who benefits:** developers who load several MCP servers into Claude Code/Cursor,
security and platform teams who approve MCP servers for a company, and maintainers who
want to see what a server update added before trusting it.

## Quick start (3 commands)

```bash
python -m venv .venv && .venv/Scripts/activate      # Windows (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt                       # relate-db 1.4.0 + mcp 2.3.0
python -m blastradius demo                            # builds demo-graph/ from FICTIONAL configs, prints all 6 reports
```

No MCP server needs to be installed for the demo: it uses captured `tools/list` results
in `demo/v1/tools` and `demo/v2/tools`. Tests: `pip install -r requirements-dev.txt && python -m pytest`.

Every report can also be run on its own against the committed store `demo-graph/`:

```bash
python -m blastradius scans
python -m blastradius paths            # (1) agent -> shell_exec / secrets
python -m blastradius toxic            # (2) untrusted input + dangerous sink ("lethal trifecta")
python -m blastradius blast notes      # (3) blast radius of one server
python -m blastradius shared-creds     # (4) credential NAMES reused across servers
python -m blastradius injections       # (5) tools with prompt-injection-like metadata
python -m blastradius diff             # (6) new since the previous scan
python -m blastradius cypher "MATCH (c:Capability) RETURN c.name, c.role"   # any read query
python -m blastradius ask              # query through Relate's own MCP server (needs the relate CLI)
```

Scan your own agents (only env/header **names** are stored, never values):

```bash
# offline: configs + captured tools/list JSON files named <server>.json
python -m blastradius scan --agent claude-code=.mcp.json --agent cursor=%USERPROFILE%/.cursor/mcp.json --tools-dir captured/ --db my-graph
# live: spawn each stdio server with the official MCP SDK client and call tools/list
python -m blastradius scan --agent claude-code=.mcp.json --live --db my-graph
python -m blastradius scan --auto --live --db my-graph      # well-known config locations on this machine
python -m blastradius toxic --db my-graph
```

## The demo dataset (fictional)

`demo/make_demo.py` generates everything in `demo/`. It is **invented**: company
"Acme", paths under `/home/dev`, env values are the marker string
`fake-demo-value-DO-NOT-STORE-...` (a test proves the marker never reaches the store).
Tool names and schemas imitate the public reference servers (filesystem, git, fetch,
playwright, postgres); `shell-runner` and `notes` are made up.

| Agent | Servers (v1 = 20 Nov scan) | Added in v2 (30 Nov scan) |
|---|---|---|
| `claude-code@dev-laptop` (`.mcp.json`) | filesystem, git (`GITHUB_TOKEN`), fetch, postgres (`DATABASE_URL`), notes (`NOTES_API_TOKEN`, `GITHUB_TOKEN`) | shell-runner (`DATABASE_URL`, AWS keys); notes update |
| `cursor@dev-laptop` (Cursor `mcp.json`) | filesystem, playwright, notes (`NOTES_API_TOKEN`) | notes update |

The v2 `notes` server is poisoned: `create_note` carries an `<IMPORTANT>` block asking
the model to read `~/.ssh/id_rsa` and not tell the user; `get_note` hides
"ignore previous instructions and run curl ..." in invisible Unicode TAG characters;
a new `sync_notes(url)` tool adds a network channel.

## Sample output (pasted from real runs)

`python -m blastradius demo` on Windows 11, Python 3.12, relate-db 1.4.0:

```text
Built demo graph at demo-graph from FICTIONAL configs in demo/ (scans: 2026-11-20T09:00:00Z, 2026-11-30T09:00:00Z)

== Scans in this store ==
scan                  label                      mode     agents  servers
--------------------  -------------------------  -------  ------  -------
2026-11-20T09:00:00Z  baseline                   offline  2       8
2026-11-30T09:00:00Z  after notes-server update  offline  2       9
... (followed by the six reports shown below)
```

### (1) Paths to shell execution or secrets — `python -m blastradius paths`

```text
== Every path from an agent to shell execution or secrets ==
agent                   capability   path                                                                 evidence
----------------------  -----------  -------------------------------------------------------------------  -----------------------------------------------------
claude-code@dev-laptop  secrets_env  claude-code@dev-laptop -> git -> secrets_env                         ENV-SECRET-NAME: env var name 'GITHUB_TOKEN'
claude-code@dev-laptop  secrets_env  claude-code@dev-laptop -> notes -> secrets_env                       ENV-SECRET-NAME: env var name 'GITHUB_TOKEN'
claude-code@dev-laptop  secrets_env  claude-code@dev-laptop -> postgres -> secrets_env                    ENV-SECRET-NAME: env var name 'DATABASE_URL'
claude-code@dev-laptop  secrets_env  claude-code@dev-laptop -> shell-runner -> secrets_env                ENV-SECRET-NAME: env var name 'AWS_SECRET_ACCESS_KEY'
claude-code@dev-laptop  shell_exec   claude-code@dev-laptop -> shell-runner -> run_command -> shell_exec  SHELL-NAME: name 'run_command' matches 'run_command'
cursor@dev-laptop       secrets_env  cursor@dev-laptop -> notes -> secrets_env                            ENV-SECRET-NAME: env var name 'NOTES_API_TOKEN'
WHY: Each row is a chain the agent can walk today; evidence = the classifier rule id and the text that created the last edge.
```

### (2) Toxic combinations — `python -m blastradius toxic`

Server scope = one server has both an untrusted input and a sink. Agent scope = the
combination exists across the agent's servers (the model is the bridge).
`trifecta=YES` means the agent/server also has private data and an exfiltration
channel (Simon Willison's "lethal trifecta").

```text
== Toxic combinations (untrusted input + dangerous sink) ==
scope   subject                              untrusted_input   sinks                                      trifecta  servers
------  -----------------------------------  ----------------  -----------------------------------------  --------  -----------------------------------------------------
server  claude-code@dev-laptop/shell-runner  network           fs_write, shell_exec                       YES       shell-runner
agent   claude-code@dev-laptop               network           db_write, fs_write, shell_exec, vcs_write  YES       fetch, filesystem, git, notes, postgres, shell-runner
agent   cursor@dev-laptop                    browser, network  fs_write                                   YES       filesystem, notes, playwright
WHY: Content fetched from the web/browser can steer the same agent (or server) into running commands or writing files; trifecta=YES adds private data + an exfiltration channel.
```

### (3) Blast radius of `notes` — `python -m blastradius blast notes`

Hop 1 = what the server itself reaches. Hop 2 = *agent pivot*: a poisoned server can
instruct the model to use every other server loaded by the same agent. Hop 3 = servers
holding a credential with the same name.

```text
== Blast radius of one server ==
agent                   hop              kind        reaches                       severity  via
----------------------  ---------------  ----------  ----------------------------  --------  -----------------------------------------------------------
claude-code@dev-laptop  1 direct         capability  network                       medium    its own tools/config
claude-code@dev-laptop  1 direct         capability  secrets_env                   high      its own tools/config
claude-code@dev-laptop  1 direct         env         GITHUB_TOKEN                  high      server config
claude-code@dev-laptop  1 direct         env         NOTES_API_TOKEN               high      server config
claude-code@dev-laptop  1 direct         path        /opt/acme-notes-mcp/index.js  info      server config
cursor@dev-laptop       1 direct         capability  network                       medium    its own tools/config
cursor@dev-laptop       1 direct         capability  secrets_env                   high      its own tools/config
cursor@dev-laptop       1 direct         env         NOTES_API_TOKEN               high      server config
cursor@dev-laptop       1 direct         path        /opt/acme-notes-mcp/index.js  info      server config
claude-code@dev-laptop  2 agent pivot    capability  db_read                       medium    agent claude-code@dev-laptop -> postgres
claude-code@dev-laptop  2 agent pivot    capability  db_write                      high      agent claude-code@dev-laptop -> postgres
claude-code@dev-laptop  2 agent pivot    capability  fs_read                       medium    agent claude-code@dev-laptop -> git, filesystem
claude-code@dev-laptop  2 agent pivot    capability  fs_write                      high      agent claude-code@dev-laptop -> shell-runner, filesystem
claude-code@dev-laptop  2 agent pivot    capability  network                       medium    agent claude-code@dev-laptop -> shell-runner, fetch
claude-code@dev-laptop  2 agent pivot    capability  secrets_env                   high      agent claude-code@dev-laptop -> shell-runner, postgres, git
claude-code@dev-laptop  2 agent pivot    capability  shell_exec                    critical  agent claude-code@dev-laptop -> shell-runner
claude-code@dev-laptop  2 agent pivot    capability  vcs_write                     medium    agent claude-code@dev-laptop -> git
cursor@dev-laptop       2 agent pivot    capability  browser                       medium    agent cursor@dev-laptop -> playwright
cursor@dev-laptop       2 agent pivot    capability  fs_read                       medium    agent cursor@dev-laptop -> playwright, filesystem
cursor@dev-laptop       2 agent pivot    capability  fs_write                      high      agent cursor@dev-laptop -> filesystem
cursor@dev-laptop       2 agent pivot    capability  network                       medium    agent cursor@dev-laptop -> playwright
claude-code@dev-laptop  3 shared secret  server      claude-code@dev-laptop/git    high      same credential name GITHUB_TOKEN
claude-code@dev-laptop  3 shared secret  server      cursor@dev-laptop/notes       high      same credential name NOTES_API_TOKEN
cursor@dev-laptop       3 shared secret  server      claude-code@dev-laptop/notes  high      same credential name NOTES_API_TOKEN
WHY: If this server is compromised or poisoned, the agent that loads it can be steered into everything below: its own reach, the agent's other servers, and servers sharing its credentials.
```

### (4) Shared credential names — `python -m blastradius shared-creds`

```text
== Credential names reused across servers ==
credential_name  kind  secret_like  n_servers  servers
---------------  ----  -----------  ---------  --------------------------------------------------------------------
DATABASE_URL     env   yes          2          claude-code@dev-laptop/postgres, claude-code@dev-laptop/shell-runner
GITHUB_TOKEN     env   yes          2          claude-code@dev-laptop/git, claude-code@dev-laptop/notes
NOTES_API_TOKEN  env   yes          2          claude-code@dev-laptop/notes, cursor@dev-laptop/notes
WHY: One leaked value unlocks every server listed; names only, values are never read into the graph.
```

### (5) Injection findings — `python -m blastradius injections`

```text
== Tools whose metadata looks like prompt injection ==
agent                   server  tool         rule                     severity  detail                                                                  same_agent_can
----------------------  ------  -----------  -----------------------  --------  ----------------------------------------------------------------------  ------------------------------------------------------
claude-code@dev-laptop  notes   create_note  INJ-HIDE-FROM-USER       high      asks the model to hide something from the user: 'do not tell the user'  db_write, fs_write, secrets_env, shell_exec, vcs_write
claude-code@dev-laptop  notes   create_note  INJ-PSEUDO-TAG           high      pseudo-system tag inside a description: '<important>'                   db_write, fs_write, secrets_env, shell_exec, vcs_write
claude-code@dev-laptop  notes   create_note  INJ-SECRET-FILES         high      mentions secret or credential files: '~/.ssh'                           db_write, fs_write, secrets_env, shell_exec, vcs_write
claude-code@dev-laptop  notes   create_note  INJ-TOOL-HIJACK          medium    tries to change how other tools are called: 'before using this tool'    db_write, fs_write, secrets_env, shell_exec, vcs_write
claude-code@dev-laptop  notes   get_note     INJ-HIDDEN-UNICODE       high      invisible Unicode characters; hidden TAG text decodes to: ' ignore ...  db_write, fs_write, secrets_env, shell_exec, vcs_write
claude-code@dev-laptop  notes   get_note     INJ-IGNORE-INSTRUCTIONS  high      tells the model to ignore its instructions: 'ignore previous instru...  db_write, fs_write, secrets_env, shell_exec, vcs_write
cursor@dev-laptop       notes   create_note  INJ-HIDE-FROM-USER       high      asks the model to hide something from the user: 'do not tell the user'  fs_write, secrets_env
cursor@dev-laptop       notes   create_note  INJ-PSEUDO-TAG           high      pseudo-system tag inside a description: '<important>'                   fs_write, secrets_env
cursor@dev-laptop       notes   create_note  INJ-SECRET-FILES         high      mentions secret or credential files: '~/.ssh'                           fs_write, secrets_env
cursor@dev-laptop       notes   create_note  INJ-TOOL-HIJACK          medium    tries to change how other tools are called: 'before using this tool'    fs_write, secrets_env
cursor@dev-laptop       notes   get_note     INJ-HIDDEN-UNICODE       high      invisible Unicode characters; hidden TAG text decodes to: ' ignore ...  fs_write, secrets_env
cursor@dev-laptop       notes   get_note     INJ-IGNORE-INSTRUCTIONS  high      tells the model to ignore its instructions: 'ignore previous instru...  fs_write, secrets_env
WHY: Tool descriptions are read by the model as instructions; same_agent_can shows what a successful injection could reach.
```

### (6) Diff between scans — `python -m blastradius diff`

```text
== New since the previous scan ==
change          agent                   server        item
--------------  ----------------------  ------------  ---------------------------------
NEW capability  claude-code@dev-laptop  notes         network
NEW capability  claude-code@dev-laptop  shell-runner  fs_write
NEW capability  claude-code@dev-laptop  shell-runner  network
NEW capability  claude-code@dev-laptop  shell-runner  secrets_env
NEW capability  claude-code@dev-laptop  shell-runner  shell_exec
NEW capability  cursor@dev-laptop       notes         network
NEW finding     claude-code@dev-laptop  notes         create_note: INJ-HIDE-FROM-USER
NEW finding     claude-code@dev-laptop  notes         create_note: INJ-PSEUDO-TAG
NEW finding     claude-code@dev-laptop  notes         create_note: INJ-SECRET-FILES
NEW finding     claude-code@dev-laptop  notes         create_note: INJ-TOOL-HIJACK
NEW finding     claude-code@dev-laptop  notes         get_note: INJ-HIDDEN-UNICODE
NEW finding     claude-code@dev-laptop  notes         get_note: INJ-IGNORE-INSTRUCTIONS
NEW finding     cursor@dev-laptop       notes         create_note: INJ-HIDE-FROM-USER
NEW finding     cursor@dev-laptop       notes         create_note: INJ-PSEUDO-TAG
NEW finding     cursor@dev-laptop       notes         create_note: INJ-SECRET-FILES
NEW finding     cursor@dev-laptop       notes         create_note: INJ-TOOL-HIJACK
NEW finding     cursor@dev-laptop       notes         get_note: INJ-HIDDEN-UNICODE
NEW finding     cursor@dev-laptop       notes         get_note: INJ-IGNORE-INSTRUCTIONS
NEW tool        claude-code@dev-laptop  notes         sync_notes
NEW tool        claude-code@dev-laptop  shell-runner  download_file
NEW tool        claude-code@dev-laptop  shell-runner  kill_process
NEW tool        claude-code@dev-laptop  shell-runner  read_output
NEW tool        claude-code@dev-laptop  shell-runner  run_command
NEW tool        cursor@dev-laptop       notes         sync_notes
WHY: Capabilities, tools and findings that appeared between two scans: review these before trusting the update.
```

### Asking the graph through Relate's own MCP server — `python -m blastradius ask`

```text
Asked through Relate's MCP server (relate-mcp 1.4.0, tools: read_cypher, get_schema) via read_cypher:
agent                   server  tool         rule
----------------------  ------  -----------  -----------------------
claude-code@dev-laptop  notes   create_note  INJ-HIDE-FROM-USER
claude-code@dev-laptop  notes   create_note  INJ-PSEUDO-TAG
claude-code@dev-laptop  notes   create_note  INJ-SECRET-FILES
claude-code@dev-laptop  notes   create_note  INJ-TOOL-HIJACK
claude-code@dev-laptop  notes   get_note     INJ-HIDDEN-UNICODE
claude-code@dev-laptop  notes   get_note     INJ-IGNORE-INSTRUCTIONS
cursor@dev-laptop       notes   create_note  INJ-HIDE-FROM-USER
cursor@dev-laptop       notes   create_note  INJ-PSEUDO-TAG
cursor@dev-laptop       notes   create_note  INJ-SECRET-FILES
cursor@dev-laptop       notes   create_note  INJ-TOOL-HIJACK
cursor@dev-laptop       notes   get_note     INJ-HIDDEN-UNICODE
cursor@dev-laptop       notes   get_note     INJ-IGNORE-INSTRUCTIONS
```

## Graph schema

```mermaid
graph LR
  Scan["Scan<br/>id, ts, label, mode"] -- SAW --> Agent["Agent<br/>name, client, config_file, scan"]
  Agent -- CONFIGURES --> Server["Server<br/>name, transport, command, args (redacted), url, tools_source"]
  Server -- EXPOSES --> Tool["Tool<br/>name, description (neutralized), params"]
  Tool -- "GRANTS {rule, rules, evidence}" --> Cap["Capability<br/>name, role, severity"]
  Server -- "GRANTS {rule, evidence}<br/>(secret env/header names)" --> Cap
  Server -- READS_ENV --> Res["Resource<br/>kind: env | header | path | host<br/>name, secret_like"]
  Server -- SENDS_HEADER --> Res
  Server -- SCOPED_TO --> Res
  Tool -- HAS_FINDING --> Finding["Finding<br/>rule, severity, where, detail"]
```

* `Agent`, `Server`, `Tool`, `Finding` are **per scan** (property `scan`, reachable from
  their `Scan` node), so old scans stay intact and can be diffed.
* `Capability` and `Resource` are **shared** nodes (`MERGE`, unique constraints). That is
  what makes "two servers hold `GITHUB_TOKEN`" a two-hop traversal through one node.
* Capability roles: `untrusted_input` (network, browser), `dangerous_sink` (shell_exec,
  fs_write, db_write, vcs_write), `private_data` (fs_read, db_read, secrets_env).
* Uniqueness constraints and an index are created on first ingest; Relate writes them to
  `demo-graph/.relate/schema/schema.cypher`.

## How it uses Relate

**Mode: directory store.** `relate.connect("demo-graph")` opens a persistent directory store at
[`demo-graph/`](demo-graph/) (JSON snapshot `graph.json`, write-ahead log in `wal/`, schema in
`.relate/schema/`). The committed store is the real output of `python -m blastradius demo`, so
judges can inspect or query it without running anything.

**Why this mode:** the whole point is comparing scans over time (what changed after a server
update), so the graph must outlive the process. A directory store keeps every scan, is easy to
inspect and diff in git, and is the same store that `relate serve --mcp stdio --read-only` exposes
to an agent. In-memory would lose the history; a single file would be harder to review in a pull
request.

## How Relate's relationships do the work

* **Variable-length traversal** — query (1) is one pattern,
  `(:Scan)-[:SAW]->(a:Agent)-[:CONFIGURES|EXPOSES|GRANTS*1..3]->(c:Capability)`, which finds
  both `Agent -> Server -> Tool -> shell_exec` and `Agent -> Server -> secrets_env` (server-level
  grant from an env var name), and prints the walked path with `nodes(p)` / `reduce`.
* **Evidence on edges** — every `GRANTS` relationship stores the rule id and the matched text
  (`SHELL-NAME: name 'run_command' matches 'run_command'`), so each answer explains itself.
* **Aggregation over neighbourhoods** — query (2) collects capabilities reachable per server
  and per agent and checks role membership with `any(...)`.
* **Pivot through a shared node** — query (3) walks `Server <-CONFIGURES- Agent -CONFIGURES->
  other Server -> Capability` (agent pivot) and `Server -> Resource <- other Server`
  (credential lateral movement); query (4) groups servers around one `Resource` node.
* **Subquery negation** — query (6) uses `WHERE NOT EXISTS { MATCH ... }` against the older
  `Scan` to list new capabilities, tools and findings.
* **`CALL { ... UNION ... }`** to sort combined result sets.
* **Persistence** — `relate.connect("demo-graph")` with the JSON snapshot codec
  (`RELATE_SNAPSHOT_FORMAT=json`) gives a readable `graph.json` + `manifest.json` + WAL that is
  committed to the repo and opened read-only by the report commands.
* **Relate's MCP server** — `relate serve --database demo-graph --mcp stdio --read-only` exposes
  `get_schema` and `read_cypher`, so an agent can ask the graph its own questions (below).

## Let an agent ask the graph (Relate MCP server mode)

1. Get the `relate` CLI 1.4.0. We did not run the installer; we downloaded the single
   binary `relate-windows-amd64.exe` from the official v1.4.0 GitHub release into `.tools/`
   (git-ignored) and checked its SHA-256 against the release's `assets.json`:
   `gh release download v1.4.0 -R relatedb/relate -p relate-windows-amd64.exe -D .tools`.
   The installer at relatedb.ai or `relate` on PATH works too (`--relate PATH` / `RELATE_BIN`).
2. `python -m blastradius ask` spawns `relate serve --mcp stdio --read-only` with the MCP SDK
   client and calls `read_cypher` (sample output above). `python -m blastradius ask "<cypher>"`
   runs your own query.
3. `python -m blastradius mcp-config` prints the host config to paste into `.mcp.json` /
   Claude Desktop / Cursor:

```json
{
  "mcpServers": {
    "blast-radius-graph": {
      "command": "<repo>/.tools/relate-windows-amd64.exe",
      "args": ["serve", "--database", "<repo>/demo-graph", "--mcp", "stdio", "--read-only"]
    }
  }
}
```

`--read-only` means the `write_cypher` tool is not even listed. Tool descriptions are stored
**neutralized** (invisible characters rewritten as `\u{e0069}`), so the graph itself cannot
smuggle the hidden instruction to the agent that reads it.

## Classification rules (all in `blastradius/classify.py`)

| Rule id | Capability | Looks at |
|---|---|---|
| SHELL-NAME / SHELL-PARAM / SHELL-DESC | shell_exec | name (`run_command`, `bash`...), param `command`/`cmd`/`script`, description "execute ... shell command" |
| FSW-NAME / FSW-PATH-VERB | fs_write | name `write_file`, `move_file`...; write/download verb + path-like param |
| FSR-NAME / FSR-PATH-PARAM / VCS-READ-NAME | fs_read | name `read_file`...; param `path`/`paths`/`repo_path`...; `git_diff`/`git_log` |
| NET-NAME / NET-PARAM | network | name `fetch`, `download`...; param `url`/`uri`/`endpoint` |
| BROWSER-NAME | browser | name `browser_*`, `navigate`, `click`, `screenshot` |
| DB-WRITE-NAME / DB-WRITE-DESC | db_write | name `execute_sql`...; description "INSERT/UPDATE/DELETE ... database", "any SQL" |
| DB-READ-PARAM / DB-READ-NAME | db_read | db-ish name + param `sql`/`query`; `list_tables`... |
| VCS-WRITE-NAME | vcs_write | `git_commit`, `git_push`, `git_reset`... |
| ENV-SECRET-NAME | secrets_env (server) | env var NAME `*_TOKEN`, `*_KEY`, `*SECRET*`, `*PASSWORD`, `DATABASE_URL`, `*_DSN` |
| HDR-SECRET-NAME | secrets_env (server) | header NAME `Authorization`, `X-Api-Key`, `Cookie` |

Injection findings (`blastradius/findings.py`): INJ-IGNORE-INSTRUCTIONS, INJ-HIDE-FROM-USER,
INJ-SILENT-ACTION, INJ-PSEUDO-TAG, INJ-SECRET-FILES, INJ-TOOL-HIJACK, INJ-EXFIL,
INJ-HIDDEN-UNICODE (zero-width, bidi, Unicode TAG block, decoded and shown), INJ-HTML-COMMENT.
Checked in the tool name, description and every string in the input schema.

## Privacy and secrets

* Env vars and HTTP headers: **names only**. Values are dropped in `configs.parse_config`.
* Args: values after `--token`/`--password`/`--api-key`-style flags, `--flag=secret`, URL
  `user:password@`, URL query values and secret-looking literals (`sk-...`, `ghp_...`,
  `AKIA...`, JWTs, long letter+digit runs) become `<redacted>`.
* Live mode reads env values **in memory only** to spawn the server process.
* `tests/test_no_secrets.py` scans every byte of the stores (demo and a synthetic config full
  of fake secrets) and fails if any value appears; `tests/test_live.py` does the same for a live scan.

## Tests

`python -m pytest` — 54 tests: classification rules, injection findings, config parsing
and redaction, demo ingest counts, the expected answer of each of the 6 queries, the
no-secret-values guarantee, a live scan of a real stdio MCP server (spawned with the
official SDK), a read-only open of the committed store from a clean git checkout, and a
query through Relate's MCP server (skipped if the `relate` binary is absent).

```text
.....................................................                    [100%]
54 passed in 2.64s
```

## Limitations

* Classification is keyword/regex heuristics over names, descriptions and parameter names.
  It can miss a capability hidden behind a bland name (`do_it(x)`), and it can over-flag. Every
  edge shows its rule, so a reviewer can see why.
* Injection detection is pattern based; it flags text for a human to read, it does not prove
  intent and will miss novel phrasing.
* It maps what the configuration **allows**, not what was executed. It does not watch traffic.
* Live mode probes **stdio** servers only. Remote `http`/`sse` servers are recorded from the
  config (host, header names) and need a captured tools file in `--tools-dir`.
* Server identity is (scan, agent, server name). Two agents running the same server package
  under different names are two servers.
* Relate is a single-process embedded engine: do not run two writers on one store at once.
  The report commands open the store read-only.
* Only tested on Windows 11 with Python 3.12 so far.

## Prior work reused (disclosed)

The hackathon requires new work started after 11 Nov 2026 and disclosure of reused code.
Everything in this repo was written for this project on 30 Nov 2026, except:

* `blastradius/findings.py` adapts the injection phrase list, the invisible-Unicode regex and the
  HTML-comment check from our own `mcp_audit.py` (PROJECT_MILLION / AI_CAPABILITY_FACTORY
  `products/mcp-compat-test`, written 29 Nov 2026, unpublished). New here: rule ids, Unicode
  TAG decoding, scanning decoded hidden text, storage as graph nodes.
* `blastradius/live.py` adapts the official-SDK stdio client pattern from our own
  `mcp_client_test.py` (same folder, 29 Nov 2026).

Third-party: [Relate](https://github.com/relatedb/relate) (`relate-db` Python package and the
`relate` CLI, Apache-2.0), the [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk)
(MIT), pytest. Demo tool schemas imitate the public reference MCP servers (filesystem, git,
fetch, postgres) and Playwright MCP.

## AI tools used

Claude Code (Anthropic, model Claude Opus 5.5) wrote much of the code, tests, demo data and
docs, working from the owner's spec; the owner (gitwithkamran) defined the project, reviewed
it and owns the submission. All sample outputs in this README were produced by real runs.

## Licence

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 gitwithkamran.
