# Video script — MCP Blast Radius (target 1:50, max 2:00)

All numbers and outputs below come from real runs of `python -m blastradius ...` on the
fictional demo dataset (see README "Sample output"). Record in a terminal at 120+ columns.

| Time | Narration (spoken) | On screen |
|---|---|---|
| 0:00-0:12 | "My coding agent loads six MCP servers. Each looks harmless alone. But the model sits in the middle and can chain them. So what can it actually reach?" | Title card "MCP Blast Radius — built on Relate". Then `demo/v2/claude_code.mcp.json` open, scrolling past filesystem, git, fetch, postgres, notes, shell-runner. |
| 0:12-0:25 | "MCP Blast Radius reads the agent configs, lists every server's tools, classifies them with simple rules, and stores everything as a Relate graph. Only env var names are stored, never values." | Run `python -m blastradius demo`; pause on "Built demo graph at demo-graph" and the Scans table (2 scans, 8 then 9 servers). Briefly show `demo-graph/graph.json` in the file tree. |
| 0:25-0:40 | "Question one: which agent can reach a shell or secrets? One variable-length traversal answers it, and every edge says which rule created it." | `python -m blastradius paths`. Highlight the row `claude-code@dev-laptop -> shell-runner -> run_command -> shell_exec` and its evidence `SHELL-NAME`. |
| 0:40-0:55 | "Question two: toxic combinations. Untrusted web input plus a dangerous sink. Both agents have one, and both also have private data plus an exfiltration channel: the lethal trifecta." | `python -m blastradius toxic`. Highlight the three rows and the `trifecta YES` column. |
| 0:55-1:15 | "The notes server was updated. Its new tool description hides an instruction to read the SSH key, and another one is written in invisible Unicode. We decode it." | `python -m blastradius injections`. Highlight `INJ-SECRET-FILES`, `INJ-HIDE-FROM-USER`, `INJ-HIDDEN-UNICODE` and the `same_agent_can` column showing `shell_exec`. |
| 1:15-1:32 | "So what's the blast radius of notes? Its own network and tokens, then the agent pivot: through the model it reaches the shell, the database and git. And two other servers share its token names." | `python -m blastradius blast notes`. Scroll through hop 1, hop 2 (shell_exec critical, db_write, vcs_write), hop 3 (git via GITHUB_TOKEN, the other agent's notes via NOTES_API_TOKEN). |
| 1:32-1:42 | "Scans are kept with timestamps, so the diff shows exactly what the update added before you trust it." | `python -m blastradius diff`: NEW capability rows (notes network, shell-runner shell_exec), NEW tool sync_notes, NEW finding rows. |
| 1:42-1:55 | "And the agent can ask the graph itself, through Relate's own MCP server, read-only. 54 tests pass. Built with Relate, the MCP Python SDK and Claude Code." | `python -m blastradius ask` output (header line "Asked through Relate's MCP server (relate-mcp 1.4.0, tools: read_cypher, get_schema)"). Then `python -m pytest -q` showing `54 passed`. End card with repo URL. |

Notes for recording:
* Do not show any real config or real home-directory path; use only the `demo/` files.
* Run `python -m blastradius demo` once before recording so later commands are instant.
* If the `relate` binary is not in `.tools/`, skip the `ask` shot or download it first (README).
