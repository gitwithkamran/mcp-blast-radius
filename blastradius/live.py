"""Get each server's tools/list: live (official MCP Python SDK client over stdio) or
offline (a captured tools JSON file per server, so the demo runs with no servers).

The live client pattern (StdioServerParameters -> stdio_client -> ClientSession ->
initialize -> list_tools -> model_dump) is adapted from our earlier
`mcp_client_test.py` (AI_CAPABILITY_FACTORY, 29 Nov 2026), disclosed in README.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path


def load_captured(tools_dir: str | os.PathLike, server_name: str) -> tuple[list[dict] | None, str]:
    """Return (tools, source). Accepts {"tools": [...]} (a saved tools/list result) or a bare list."""
    p = Path(tools_dir) / f"{server_name}.json"
    if not p.is_file():
        return None, "missing"
    data = json.loads(p.read_text(encoding="utf-8"))
    tools = data.get("tools", []) if isinstance(data, dict) else data
    return [t for t in tools if isinstance(t, dict)], f"captured:{p.name}"


async def _list_stdio(entry: dict, timeout: float) -> list[dict]:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = None
    if entry.get("env"):
        env = {**os.environ, **{str(k): str(v) for k, v in entry["env"].items()}}  # in memory only
    params = StdioServerParameters(command=entry["command"], args=[str(a) for a in entry.get("args") or []],
                                   env=env, cwd=entry.get("cwd"))
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await asyncio.wait_for(s.initialize(), timeout)
            res = await asyncio.wait_for(s.list_tools(), timeout)
            return [t.model_dump(by_alias=True, exclude_none=True, mode="json") for t in res.tools]


def list_tools_live(entry: dict, timeout: float = 20.0) -> tuple[list[dict] | None, str]:
    """Spawn one stdio server from its raw config entry and return (tools, source/status)."""
    if not entry.get("command"):
        return None, "not-probed:remote"  # http/sse servers: only probed via captured tools
    try:
        return asyncio.run(asyncio.wait_for(_list_stdio(entry, timeout), timeout + 5)), "live:stdio"
    except Exception as e:  # unreachable server is a fact worth storing, not a crash
        return None, f"unreachable:{type(e).__name__}"
