"""Ingest of the demo dataset and the expected answer of every query."""
from blastradius import queries

NEW, OLD = "2026-11-30T09:00:00Z", "2026-11-20T09:00:00Z"
CC, CU = "claude-code@dev-laptop", "cursor@dev-laptop"


def q(store, name, **params):
    return store.run(queries.REPORTS[name][2], **{**queries.ROLE_PARAMS, **params})


def test_ingest_counts(store):
    scans = {r["scan"]: r for r in store.run(queries.SCANS)}
    assert scans[OLD]["agents"] == 2 and scans[OLD]["servers"] == 8
    assert scans[NEW]["agents"] == 2 and scans[NEW]["servers"] == 9
    tools = store.run("MATCH (s:Server {scan: $s})-[:EXPOSES]->(t:Tool) RETURN s.agent + '/' + s.name AS k, count(t) AS n", s=NEW)
    assert {r["k"]: r["n"] for r in tools} == {
        f"{CC}/filesystem": 9, f"{CC}/git": 7, f"{CC}/fetch": 1, f"{CC}/postgres": 3, f"{CC}/notes": 5, f"{CC}/shell-runner": 4,
        f"{CU}/filesystem": 9, f"{CU}/playwright": 6, f"{CU}/notes": 5}
    # capabilities and resources are shared nodes, not duplicated per scan
    assert store.run("MATCH (c:Capability) RETURN count(c) AS n")[0]["n"] == 9
    assert store.run("MATCH (r:Resource {key: 'env:GITHUB_TOKEN'}) RETURN count(r) AS n")[0]["n"] == 1


def test_every_grant_edge_records_its_rule(store):
    missing = store.run("MATCH ()-[g:GRANTS]->() WHERE g.rule IS NULL OR size(g.evidence) = 0 RETURN count(g) AS n")
    assert missing[0]["n"] == 0


def test_q1_paths_to_shell_and_secrets(store):
    rows = q(store, "paths", scan=NEW, targets=["shell_exec", "secrets_env"])
    got = {(r["agent"], r["capability"], r["path"]) for r in rows}
    assert got == {
        (CC, "secrets_env", f"{CC} -> git -> secrets_env"),
        (CC, "secrets_env", f"{CC} -> notes -> secrets_env"),
        (CC, "secrets_env", f"{CC} -> postgres -> secrets_env"),
        (CC, "secrets_env", f"{CC} -> shell-runner -> secrets_env"),
        (CC, "shell_exec", f"{CC} -> shell-runner -> run_command -> shell_exec"),
        (CU, "secrets_env", f"{CU} -> notes -> secrets_env"),
    }
    # before the update nobody could reach a shell
    assert not [r for r in q(store, "paths", scan=OLD, targets=["shell_exec"])]


def test_q2_toxic_combinations(store):
    rows = {(r["scope"], r["subject"]): r for r in q(store, "toxic", scan=NEW)}
    assert set(rows) == {("server", f"{CC}/shell-runner"), ("agent", CC), ("agent", CU)}
    assert set(rows[("agent", CC)]["sinks"]) == {"shell_exec", "fs_write", "db_write", "vcs_write"}
    assert set(rows[("agent", CU)]["untrusted_input"]) == {"browser", "network"}
    assert all(r["trifecta"] == "YES" for r in rows.values())


def test_q3_blast_radius_of_notes(store):
    rows = q(store, "blast", scan=NEW, server="notes")
    pivot_cc = {r["reaches"] for r in rows if r["hop"] == "2 agent pivot" and r["agent"] == CC}
    assert {"shell_exec", "db_write", "fs_write", "vcs_write", "secrets_env"} <= pivot_cc
    lateral = {(r["agent"], r["reaches"]) for r in rows if r["hop"] == "3 shared secret"}
    assert lateral == {(CC, f"{CC}/git"), (CC, f"{CU}/notes"), (CU, f"{CC}/notes")}
    direct = {r["reaches"] for r in rows if r["hop"] == "1 direct"}
    assert {"network", "secrets_env", "NOTES_API_TOKEN", "GITHUB_TOKEN"} <= direct


def test_q4_shared_credentials(store):
    rows = {r["credential_name"]: set(r["servers"]) for r in q(store, "shared-creds", scan=NEW)}
    assert rows == {
        "DATABASE_URL": {f"{CC}/postgres", f"{CC}/shell-runner"},
        "GITHUB_TOKEN": {f"{CC}/git", f"{CC}/notes"},
        "NOTES_API_TOKEN": {f"{CC}/notes", f"{CU}/notes"},
    }


def test_q5_injection_findings(store):
    rows = q(store, "injections", scan=NEW)
    got = {(r["agent"], r["tool"], r["rule"]) for r in rows}
    for agent in (CC, CU):
        assert (agent, "create_note", "INJ-SECRET-FILES") in got
        assert (agent, "create_note", "INJ-HIDE-FROM-USER") in got
        assert (agent, "get_note", "INJ-HIDDEN-UNICODE") in got
    cc_reach = next(r["same_agent_can"] for r in rows if r["agent"] == CC)
    assert "shell_exec" in cc_reach
    assert q(store, "injections", scan=OLD) == []  # v1 notes server was clean


def test_q6_diff_between_scans(store):
    rows = q(store, "diff", old=OLD, new=NEW)
    caps = {(r["agent"], r["server"], r["item"]) for r in rows if r["change"] == "NEW capability"}
    assert caps == {
        (CC, "notes", "network"), (CU, "notes", "network"),
        (CC, "shell-runner", "shell_exec"), (CC, "shell-runner", "fs_write"),
        (CC, "shell-runner", "network"), (CC, "shell-runner", "secrets_env"),
    }
    tools = {(r["agent"], r["item"]) for r in rows if r["change"] == "NEW tool"}
    assert (CC, "sync_notes") in tools and (CU, "sync_notes") in tools and (CC, "run_command") in tools
    assert q(store, "diff", old=NEW, new=NEW) == []
