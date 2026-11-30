import json

from blastradius.configs import REDACTED, guess_client, parse_config, sanitize_args


def test_claude_desktop_shape():
    servers = parse_config({"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "C:\\work"],
                                                  "env": {"LOG_LEVEL": "debug"}}}})
    s = servers[0]
    assert s["transport"] == "stdio" and s["env_names"] == ["LOG_LEVEL"]
    assert ("path", "C:\\work") in s["resources"]
    assert "@modelcontextprotocol/server-filesystem" in s["args"]  # package names are not mistaken for secrets


def test_cursor_remote_server_keeps_header_names_only():
    s = parse_config({"mcpServers": {"docs": {"url": "https://user:pw@mcp.example.com/sse?key=abc&v=1",
                                              "headers": {"Authorization": "Bearer xyz"}}}})[0]
    assert s["transport"] == "sse"
    assert s["header_names"] == ["Authorization"]
    assert s["url"] == f"https://mcp.example.com/sse?key={REDACTED}&v={REDACTED}"
    assert ("host", "mcp.example.com") in s["resources"]
    assert "pw" not in json.dumps(s) and "xyz" not in json.dumps(s) and "abc" not in json.dumps(s)


def test_claude_code_type_http_and_vscode_servers_and_projects():
    data = {"servers": {"gh": {"type": "http", "url": "https://api.example.com/mcp"}},
            "projects": {"/repo": {"mcpServers": {"git": {"command": "uvx", "args": ["mcp-server-git"]}}}}}
    names = {s["name"]: s["transport"] for s in parse_config(data)}
    assert names == {"gh": "http", "git": "stdio"}


def test_sanitize_args_redacts_secrets():
    args = ["--token", "s3cr3t-value", "--api-key=abc123", "--password", "hunter2",
            "postgresql://app:pw@db.internal:5432/app", "sk-live1234567890abcdef", "ghp_ABCDEFGHIJKLMNOPQRSTUVWX12",
            "--workdir", "/home/dev", "@playwright/mcp@latest"]
    out = sanitize_args(args)
    joined = " ".join(out)
    for secret in ("s3cr3t-value", "abc123", "hunter2", ":pw@", "sk-live", "ghp_"):
        assert secret not in joined
    assert "postgresql://db.internal:5432/app" in out
    assert "/home/dev" in out and "@playwright/mcp@latest" in out


def test_guess_client(tmp_path):
    assert guess_client(tmp_path / ".cursor" / "mcp.json") == "cursor"
    assert guess_client(tmp_path / "claude_desktop_config.json") == "claude-desktop"
    assert guess_client(tmp_path / ".mcp.json") == "claude-code"
