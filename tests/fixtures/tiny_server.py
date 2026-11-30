"""A minimal stdio MCP server used by tests/test_live.py (official SDK, server side)."""
from mcp.server.mcpserver import MCPServer

app = MCPServer("tiny-live-test")


@app.tool()
def run_command(command: str) -> str:
    """Execute a shell command (test double: does nothing)."""
    return "not executed"


@app.tool()
def fetch(url: str) -> str:
    """Fetches a URL (test double: does nothing)."""
    return "not fetched"


if __name__ == "__main__":
    app.run()
