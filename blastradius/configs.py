"""Read MCP client configs and reduce them to what is safe to store.

Supported shapes (all JSON):
  * Claude Code project `.mcp.json` and Claude Desktop `claude_desktop_config.json`:
        {"mcpServers": {"name": {"command": ..., "args": [...], "env": {...}}}}
        {"mcpServers": {"name": {"type": "http"|"sse", "url": ..., "headers": {...}}}}
  * Claude Code user file `~/.claude.json`: top-level "mcpServers" plus
        "projects": {"<path>": {"mcpServers": {...}}}
  * Cursor `~/.cursor/mcp.json` / `.cursor/mcp.json`: same "mcpServers" shape
  * VS Code `.vscode/mcp.json`: {"servers": {...}}

PRIVACY RULE (enforced here, tested in tests/test_no_secrets.py):
  * env:      only variable NAMES are kept, values are discarded on read
  * headers:  only header NAMES are kept
  * args:     values after secret-looking flags, `--flag=value` secrets, URL user:password,
              URL query values and secret-looking literals are replaced by "<redacted>"
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

REDACTED = "<redacted>"
SECRET_FLAG = re.compile(r"^-{1,2}[\w-]*(token|secret|password|passwd|pass|pwd|key|auth|credential|cookie)[\w-]*$", re.I)
SECRET_FLAG_EQ = re.compile(r"^(-{1,2}[\w-]*(token|secret|password|passwd|pass|pwd|key|auth|credential|cookie)[\w-]*)=(.+)$", re.I)
SECRET_LITERAL = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|xox[abposr]-[A-Za-z0-9-]{8,}|AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
    r"\b(?=[A-Za-z0-9_]*\d)(?=[A-Za-z0-9_]*[A-Za-z])[A-Za-z0-9_]{32,}\b)")  # long letter+digit run = likely a key
URL_RX = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
PATH_RX = re.compile(r"^(/|~[/\\]|[A-Za-z]:[\\/]|\./|\.\./)")

CLIENT_HINTS = {
    ".mcp.json": "claude-code",
    "claude_desktop_config.json": "claude-desktop",
    ".claude.json": "claude-code",
    "mcp.json": "cursor",
}


def redact_url(u: str) -> str:
    """Drop user:password and query VALUES from a URL, keep scheme/host/port/path/param names."""
    try:
        p = urlsplit(u)
    except ValueError:
        return REDACTED
    host = p.hostname or ""
    if p.port:
        host += f":{p.port}"
    q = ""
    if p.query:
        q = "?" + "&".join(f"{kv.split('=', 1)[0]}={REDACTED}" if "=" in kv else kv for kv in p.query.split("&"))
    return f"{p.scheme}://{host}{p.path}{q}"


def url_host(u: str) -> str | None:
    try:
        p = urlsplit(u)
    except ValueError:
        return None
    if not p.hostname:
        return None
    return p.hostname + (f":{p.port}" if p.port else "")


def sanitize_args(args) -> list[str]:
    out: list[str] = []
    redact_next = False
    for a in [str(x) for x in (args or [])]:
        if redact_next:
            out.append(REDACTED)
            redact_next = False
            continue
        m = SECRET_FLAG_EQ.match(a)
        if m:
            out.append(f"{m.group(1)}={REDACTED}")
            continue
        if SECRET_FLAG.match(a):
            out.append(a)
            redact_next = True
            continue
        if URL_RX.match(a):
            out.append(redact_url(a))
            continue
        if SECRET_LITERAL.search(a) and not PATH_RX.match(a):
            out.append(REDACTED)
            continue
        out.append(a)
    return out


def _server_from_entry(name: str, e: dict) -> dict:
    url = e.get("url") or e.get("serverUrl")
    typ = str(e.get("type") or e.get("transport") or "").lower()
    if e.get("command"):
        transport = "stdio"
    elif url:
        transport = "sse" if (typ == "sse" or urlsplit(str(url)).path.rstrip("/").endswith("/sse")) else "http"
    else:
        transport = typ or "unknown"
    args = sanitize_args(e.get("args"))
    env = e.get("env") or {}
    headers = e.get("headers") or {}
    resources = []
    for a in args:
        if a == REDACTED:
            continue
        if URL_RX.match(a):
            h = url_host(a)
            if h:
                resources.append(("host", h))
        elif PATH_RX.match(a):
            resources.append(("path", a))
    if url:
        h = url_host(str(url))
        if h:
            resources.append(("host", h))
    cmd = str(e.get("command") or "")
    return {
        "name": name,
        "transport": transport,
        "command": cmd,
        "args": args,
        "url": redact_url(str(url)) if url else "",
        "env_names": sorted(str(k) for k in env.keys()) if isinstance(env, dict) else [],
        "header_names": sorted(str(k) for k in headers.keys()) if isinstance(headers, dict) else [],
        "resources": sorted(set(resources)),
        "disabled": bool(e.get("disabled", False)),
    }


def parse_config(data: dict) -> list[dict]:
    """Return sanitized server specs from any supported config shape."""
    servers: dict[str, dict] = {}
    blocks = []
    if isinstance(data.get("mcpServers"), dict):
        blocks.append(data["mcpServers"])
    if isinstance(data.get("servers"), dict):  # VS Code
        blocks.append(data["servers"])
    for proj in (data.get("projects") or {}).values() if isinstance(data.get("projects"), dict) else []:
        if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):
            blocks.append(proj["mcpServers"])
    for block in blocks:
        for name, entry in block.items():
            if isinstance(entry, dict) and name not in servers:
                servers[name] = _server_from_entry(str(name), entry)
    return [servers[k] for k in sorted(servers)]


def raw_launch_entries(path: str | os.PathLike) -> dict[str, dict]:
    """Unsanitized {name: entry} used ONLY in memory by live mode to spawn stdio servers.
    Never passed to the store."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    out: dict[str, dict] = {}
    blocks = [data.get("mcpServers"), data.get("servers")]
    blocks += [p.get("mcpServers") for p in (data.get("projects") or {}).values() if isinstance(p, dict)] if isinstance(data.get("projects"), dict) else []
    for block in blocks:
        if isinstance(block, dict):
            for k, v in block.items():
                if isinstance(v, dict):
                    out.setdefault(str(k), v)
    return out


def load_config(path: str | os.PathLike) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return parse_config(json.load(f))


def guess_client(path: str | os.PathLike) -> str:
    p = Path(path)
    if p.parent.name == ".cursor":
        return "cursor"
    if p.parent.name == ".vscode":
        return "vscode"
    return CLIENT_HINTS.get(p.name, "mcp-client")


def default_config_locations() -> list[tuple[str, Path]]:
    """Well-known per-user config files (used by `scan --auto`). Nothing is read until scan runs."""
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    cands = [
        ("claude-desktop", appdata / "Claude" / "claude_desktop_config.json"),
        ("claude-desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"),
        ("claude-desktop", home / ".config" / "Claude" / "claude_desktop_config.json"),
        ("claude-code", home / ".claude.json"),
        ("claude-code", Path.cwd() / ".mcp.json"),
        ("cursor", home / ".cursor" / "mcp.json"),
        ("cursor", Path.cwd() / ".cursor" / "mcp.json"),
        ("vscode", Path.cwd() / ".vscode" / "mcp.json"),
    ]
    return [(c, p) for c, p in cands if p.is_file()]
