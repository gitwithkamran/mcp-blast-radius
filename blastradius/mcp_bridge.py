"""Ask the graph through Relate's OWN MCP server (`relate serve --mcp stdio --read-only`).

This is exactly what an agent host (Claude Code, Claude Desktop, Cursor) does when it loads
the config printed by `python -m blastradius mcp-config`: it spawns the relate binary and
calls its `get_schema` / `read_cypher` tools. Here the official MCP Python SDK client plays
the agent, so the path can be tested and shown without an LLM.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def find_relate(explicit: str | None = None) -> str | None:
    for cand in (explicit, os.environ.get("RELATE_BIN"),
                 str(ROOT / ".tools" / "relate-windows-amd64.exe"), str(ROOT / ".tools" / "relate"),
                 shutil.which("relate")):
        if cand and Path(cand).is_file():
            return str(Path(cand).resolve())
    return None


def serve_args(db: str) -> list[str]:
    return ["serve", "--database", str(Path(db).resolve()), "--mcp", "stdio", "--read-only"]


async def _ask(relate_bin: str, db: str, statement: str, params: dict | None, timeout: float) -> dict:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    sp = StdioServerParameters(command=relate_bin, args=serve_args(db))
    async with stdio_client(sp) as (r, w):
        async with ClientSession(r, w) as s:
            init = await asyncio.wait_for(s.initialize(), timeout)
            tools = [t.name for t in (await s.list_tools()).tools]
            args = {"statement": statement}
            if params:
                args["parameters"] = params
            res = await asyncio.wait_for(s.call_tool("read_cypher", args), timeout)
            text = " ".join(getattr(c, "text", "") for c in res.content)
            body = json.loads(text) if text.strip().startswith("{") else {"error": text}
            return {"server": f"{init.server_info.name} {init.server_info.version}", "tools": tools,
                    "is_error": bool(res.is_error) if hasattr(res, "is_error") else bool(getattr(res, "isError", False)),
                    "rows": body.get("rows") or [], "columns": body.get("columns") or [], "error": body.get("error")}


def ask(relate_bin: str, db: str, statement: str, params: dict | None = None, timeout: float = 30.0) -> dict:
    return asyncio.run(_ask(relate_bin, db, statement, params, timeout))
