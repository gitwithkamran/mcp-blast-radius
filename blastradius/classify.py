"""Transparent capability rules.

Every rule has an id, the capability it grants, what it looks at (tool name,
description, input-schema parameter names, or an env var / header NAME) and a
regex. A tool gets a capability when at least one rule matches; the GRANTS edge
in the graph records the rule id(s) and the matched text as evidence, so every
conclusion the queries print can be traced back to one line in this file.

No rule ever looks at an environment variable VALUE: values are dropped when
configs are parsed (see configs.py).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# capability -> (role, severity, one-line meaning)
CAPABILITIES = {
    "shell_exec": ("dangerous_sink", "critical", "can run arbitrary OS commands"),
    "fs_write": ("dangerous_sink", "high", "can create, change or delete files"),
    "db_write": ("dangerous_sink", "high", "can change or delete database rows/tables"),
    "vcs_write": ("dangerous_sink", "medium", "can commit/push/reset a git repository"),
    "network": ("untrusted_input", "medium", "fetches or sends data over the network (input AND exfiltration channel)"),
    "browser": ("untrusted_input", "medium", "drives a web browser: reads untrusted pages, can submit forms"),
    "fs_read": ("private_data", "medium", "can read local files"),
    "db_read": ("private_data", "medium", "can read database contents"),
    "secrets_env": ("private_data", "high", "process holds credentials (secret-looking env var / header names)"),
}
UNTRUSTED_INPUT = sorted(k for k, v in CAPABILITIES.items() if v[0] == "untrusted_input")
DANGEROUS_SINK = sorted(k for k, v in CAPABILITIES.items() if v[0] == "dangerous_sink")
PRIVATE_DATA = sorted(k for k, v in CAPABILITIES.items() if v[0] == "private_data")
EXFIL = ["network"]

PATH_PARAMS = r"^(path|paths|file|files|filepath|file_path|filename|file_name|directory|dir|dirname|folder|root|source|destination|target_path|repo_path)$"
WRITE_VERB = r"(^|_)(write|edit|create|delete|remove|move|rename|append|patch|save|download|mkdir|overwrite)(_|$)"


@dataclass(frozen=True)
class Rule:
    id: str
    capability: str
    target: str  # "name" | "desc" | "param" | "name+param" | "env" | "header"
    pattern: str
    why: str


TOOL_RULES = [
    Rule("SHELL-NAME", "shell_exec", "name", r"(shell|bash|terminal|powershell|run_command|run_script|exec_command|execute_command|spawn_process|subprocess)", "tool name says it runs commands"),
    Rule("SHELL-PARAM", "shell_exec", "param", r"^(command|cmd|commandline|command_line|script|shell_command)$", "takes a parameter named like a shell command"),
    Rule("SHELL-DESC", "shell_exec", "desc", r"(execut|run)\w* (an? |any |arbitrary )?(shell|terminal|system|os) command", "description says it executes commands"),
    Rule("FSW-NAME", "fs_write", "name", r"((write|edit|create|delete|remove|move|rename|append|patch|save)_?(file|files|directory|dir|folder))|((file|directory)_(write|edit|create|delete|move))", "tool name writes files/directories"),
    Rule("FSW-PATH-VERB", "fs_write", "name+param", WRITE_VERB + "||" + PATH_PARAMS, "write verb in name AND a path-like parameter"),
    Rule("FSR-NAME", "fs_read", "name", r"(read|list|get|search|find|stat|tree)_?(file|files|directory|directories|dir|folder|text_file|multiple_files)|file_info", "tool name reads files/directories"),
    Rule("FSR-PATH-PARAM", "fs_read", "param", PATH_PARAMS, "takes a path-like parameter"),
    Rule("NET-PARAM", "network", "param", r"^(url|urls|uri|endpoint|href|link|webhook|webhook_url)$", "takes a URL parameter"),
    Rule("NET-NAME", "network", "name", r"(fetch|http|download|request|curl|wget|web_search|search_web|scrape|crawl|webhook|send_email|post_message)", "tool name does network I/O"),
    Rule("BROWSER-NAME", "browser", "name", r"(browser|navigate|click|screenshot|playwright|puppeteer|goto|evaluate|fill_form|page_)", "tool name drives a browser"),
    Rule("DB-WRITE-NAME", "db_write", "name", r"(insert|update_rows|delete_rows|drop_table|alter_table|create_table|execute_sql|exec_sql|run_sql|write_query|execute_query)", "tool name changes a database"),
    Rule("DB-WRITE-DESC", "db_write", "desc", r"(insert|update|delete|drop|alter|truncate)\b.{0,40}\b(rows?|tables?|sql|statements?|database)|any sql|arbitrary sql", "description says it can modify data"),
    Rule("DB-READ-PARAM", "db_read", "name+param", r"(sql|query|select|table|database|db)||^(sql|query|statement)$", "database-ish name AND a sql/query parameter"),
    Rule("DB-READ-NAME", "db_read", "name", r"(list_tables|describe_table|read_query|select_rows|get_schema|query_database)", "tool name reads a database"),
    Rule("VCS-WRITE-NAME", "vcs_write", "name", r"git_(commit|push|add|reset|checkout|create_branch|merge|rebase|tag|stash)", "tool name changes git state"),
    Rule("VCS-READ-NAME", "fs_read", "name", r"git_(status|diff|log|show|blame|diff_staged|diff_unstaged)", "tool name reads repository contents"),
]

ENV_RULES = [
    Rule("ENV-SECRET-NAME", "secrets_env", "env", r"(TOKEN|SECRET|PASSWORD|PASSWD|_PASS|_PWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH|_KEY)$|^(DATABASE_URL|.*_DSN|.*CONNECTION_STRING)$", "env var NAME looks like a credential"),
]
HEADER_RULES = [
    Rule("HDR-SECRET-NAME", "secrets_env", "header", r"^(authorization|proxy-authorization|x-api-key|api-key|x-auth-token|cookie)$", "HTTP header NAME carries a credential"),
]


def _param_names(schema) -> list[str]:
    if not isinstance(schema, dict):
        return []
    props = schema.get("properties") or {}
    return [str(k) for k in props.keys()] if isinstance(props, dict) else []


def classify_tool(tool: dict) -> dict[str, dict]:
    """Return {capability: {"rules": [...], "evidence": [...]}} for one tools/list entry."""
    name = str(tool.get("name") or "")
    lname = name.lower()
    desc = str(tool.get("description") or "").lower()
    params = [p.lower() for p in _param_names(tool.get("inputSchema") or tool.get("input_schema") or {})]
    hits: dict[str, dict] = {}

    def add(rule: Rule, evidence: str):
        h = hits.setdefault(rule.capability, {"rules": [], "evidence": []})
        if rule.id not in h["rules"]:
            h["rules"].append(rule.id)
            h["evidence"].append(f"{rule.id}: {evidence}")

    for r in TOOL_RULES:
        if r.target == "name":
            m = re.search(r.pattern, lname)
            if m:
                add(r, f"name '{name}' matches '{m.group(0)}'")
        elif r.target == "desc":
            m = re.search(r.pattern, desc)
            if m:
                add(r, f"description contains '{m.group(0)}'")
        elif r.target == "param":
            for p in params:
                if re.search(r.pattern, p):
                    add(r, f"parameter '{p}'")
                    break
        elif r.target == "name+param":
            name_rx, param_rx = r.pattern.split("||")
            m = re.search(name_rx, lname)
            p = next((p for p in params if re.search(param_rx, p)), None)
            if m and p:
                add(r, f"name '{name}' matches '{m.group(0).strip('_')}' + parameter '{p}'")
    # a tool that writes via a path parameter is not also flagged fs_read by the bare path rule
    if "fs_write" in hits and "fs_read" in hits and hits["fs_read"]["rules"] == ["FSR-PATH-PARAM"]:
        del hits["fs_read"]
    # web_search-style "query" params are not databases: DB-READ-PARAM already needs a db-ish name
    return hits


def classify_env_name(name: str) -> Rule | None:
    for r in ENV_RULES:
        if re.search(r.pattern, name.upper()):
            return r
    return None


def classify_header_name(name: str) -> Rule | None:
    for r in HEADER_RULES:
        if re.search(r.pattern, name.lower()):
            return r
    return None
