# Use CommitGuard with your AI tool

CommitGuard is a standard MCP server, so it works with any MCP client. Every client starts it one of two ways: it runs a command and talks over **stdio** (most editors), or it connects to a URL over **streamable HTTP** (a shared or hosted server). Both are tested on every push on Linux (Python 3.11 to 3.13) and Windows (3.12), and every night on macOS; on pull requests only the Linux runs block a merge. The tests use the official MCP client SDK and the MCP Inspector.

## 1. Install

Pick one. Python 3.11 or newer.

| How | Command | Then the server command is |
|---|---|---|
| pipx (recommended) | `pipx install commitguard-mcp` | `commitguard-server` |
| uv | nothing to install | `uvx --from commitguard-mcp commitguard-server` |
| pip in a virtual environment | `pip install commitguard-mcp` | the full path to `commitguard-server` in that environment |
| Docker | `docker pull ghcr.io/bharathg217/commitguard:0.4.0` | see [Docker](#docker) below |

Try it with the demo tracker first: `commitguard --db ~/commitguard.db seed`.

Editors start the server without your shell's PATH set-up, so if a config below can't find `commitguard-server`, use its absolute path. Find it with `which commitguard-server` (macOS, Linux) or `where commitguard-server` (Windows).

## 2. The settings every client needs

| Variable | Example | Why |
|---|---|---|
| `COMMITGUARD_DB` | `/Users/you/commitguard.db` or `C:\Users\you\commitguard.db` (inside JSON, double each backslash) | Proposal queue and audit log. Use an absolute path |
| `COMMITGUARD_AGENT_ID` | `my-assistant` | Who the agent is, in logs, comments and proposals |
| `COMMITGUARD_BACKEND` | `github`, `jira` or `github,jira` | Leave unset for the demo tracker |
| `COMMITGUARD_GITHUB_REPOS`, `COMMITGUARD_GITHUB_TOKEN` | `acme/app` | Only with GitHub (see the README) |
| `COMMITGUARD_GITHUB_API_URL` | `https://ghes.example.com/api/v3` | Only for GitHub Enterprise Server or GHE.com |
| `COMMITGUARD_JIRA_URL`, `_PROJECTS`, `_EMAIL`, `_TOKEN` | `https://acme.atlassian.net`, `ENG` | Only with Jira (see the README) |
| `COMMITGUARD_JIRA_FLAVOR` | `datacenter` | Only for Jira Data Center or Server (no `_EMAIL`; `_TOKEN` is a personal access token) |

## 3. Client configs

### Claude Code

```bash
claude mcp add --env COMMITGUARD_DB=$HOME/commitguard.db --env COMMITGUARD_AGENT_ID=claude-code \
  --transport stdio commitguard -- commitguard-server
```

Add `--scope project` to share it with your team through `.mcp.json` in the repository. Don't put a real tracker token there: the agent can read that file. For real tokens, use the [broker](BROKER.md).

### Claude Desktop

Settings → Developer → Edit Config, which opens `claude_desktop_config.json`:
- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`
- Linux: `~/.config/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "commitguard": {
      "command": "commitguard-server",
      "env": { "COMMITGUARD_DB": "/Users/you/commitguard.db", "COMMITGUARD_AGENT_ID": "claude-desktop" }
    }
  }
}
```

Restart Claude Desktop completely after saving.

### VS Code (GitHub Copilot agent mode)

`.vscode/mcp.json` in the workspace, or **MCP: Open User Configuration** for all workspaces. Note the key is `servers`:

```json
{
  "servers": {
    "commitguard": {
      "type": "stdio",
      "command": "commitguard-server",
      "env": { "COMMITGUARD_DB": "${workspaceFolder}/.commitguard.db", "COMMITGUARD_AGENT_ID": "vscode" }
    }
  }
}
```

### Cursor

`.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` for all projects:

```json
{
  "mcpServers": {
    "commitguard": {
      "command": "commitguard-server",
      "env": { "COMMITGUARD_DB": "/Users/you/commitguard.db", "COMMITGUARD_AGENT_ID": "cursor" }
    }
  }
}
```

### Windsurf

`~/.codeium/windsurf/mcp_config.json` (the file the editor reads; Windsurf Next uses `~/.codeium/windsurf-next/`). Cascade's own settings file is `~/.config/devin/mcp_config.json` (Windows: `%AppData%\devin\mcp_config.json`) and takes the same format. Press refresh in the MCP panel after saving:

```json
{
  "mcpServers": {
    "commitguard": {
      "command": "commitguard-server",
      "env": { "COMMITGUARD_DB": "/Users/you/commitguard.db", "COMMITGUARD_AGENT_ID": "windsurf" }
    }
  }
}
```

### Zed

`zed: open settings file`, then add under `context_servers`:

```json
{
  "context_servers": {
    "commitguard": {
      "command": "commitguard-server",
      "args": [],
      "env": { "COMMITGUARD_DB": "/Users/you/commitguard.db", "COMMITGUARD_AGENT_ID": "zed" }
    }
  }
}
```

### Cline

MCP Servers icon → Configure → Configure MCP Servers (opens `cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "commitguard": {
      "command": "commitguard-server",
      "args": [],
      "env": { "COMMITGUARD_DB": "/Users/you/commitguard.db", "COMMITGUARD_AGENT_ID": "cline" },
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

Keep `autoApprove` empty: `propose_update` only files a proposal, but reviewing each call is the point.

### Continue

`.continue/mcpServers/commitguard.yaml` in the workspace (MCP tools run in agent mode):

```yaml
name: CommitGuard
version: 0.0.1
schema: v1
mcpServers:
  - name: commitguard
    type: stdio
    command: commitguard-server
    env:
      COMMITGUARD_DB: /Users/you/commitguard.db
      COMMITGUARD_AGENT_ID: continue
```

### Any other MCP client

Use the same three facts: command `commitguard-server`, no arguments, and the environment variables above. For a shared server, run it over HTTP (next section) and point the client at `http://<host>:8080/mcp`.

## 4. A shared server over HTTP

For coding agents with a shell this is the recommended set-up: the server holds the tracker tokens and each agent gets only a CommitGuard key. Step-by-step: [BROKER.md](BROKER.md).

```bash
commitguard new-agent-key claude-code          # prints the key once, and the line for the server
COMMITGUARD_TRANSPORT=streamable-http COMMITGUARD_DB=/srv/commitguard.db \
COMMITGUARD_AGENT_KEYS=claude-code=<hash printed above> \
COMMITGUARD_ALLOWED_HOSTS=mcp.example.com HOST=0.0.0.0 PORT=8080 commitguard-server
```

Without agent keys the server refuses to listen on anything but 127.0.0.1, unless `COMMITGUARD_ALLOW_UNAUTHENTICATED=1` says something in front authenticates every request. Each key is its own agent, with its own identity in proposals and logs and its own leak-guard memory. Every request must carry `Authorization: Bearer <key>`; without it the server answers 401 (except `/healthz`, `/readyz` and `/metrics`; turn metrics off with `COMMITGUARD_METRICS=0` on exposed hosts). Put it behind HTTPS. Client examples (add the header with your client's headers setting where it isn't shown):

| Client | Remote config |
|---|---|
| Claude Code | `claude mcp add --transport http commitguard https://mcp.example.com/mcp --header "Authorization: Bearer <key>"` |
| VS Code | `"servers": {"commitguard": {"type": "http", "url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer <key>"}}}` |
| Zed | `"context_servers": {"commitguard": {"url": "https://mcp.example.com/mcp"}}` |
| Windsurf | `"mcpServers": {"commitguard": {"serverUrl": "https://mcp.example.com/mcp"}}` |
| Cline | `"mcpServers": {"commitguard": {"type": "streamableHttp", "url": "https://mcp.example.com/mcp"}}` |
| Continue | `type: streamable-http` with `url: https://mcp.example.com/mcp` |

## Docker

stdio, for an editor (data kept in a named volume):

```json
{
  "mcpServers": {
    "commitguard": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "-e", "COMMITGUARD_TRANSPORT=stdio", "-e", "COMMITGUARD_AGENT_ID=docker",
               "-e", "COMMITGUARD_SEED_DEMO=1",
               "-v", "commitguard-data:/data", "ghcr.io/bharathg217/commitguard:0.4.0"]
    }
  }
}
```

HTTP: make a key with `commitguard new-agent-key my-agent`, then `docker run -p 127.0.0.1:8080:8080 -v commitguard-data:/data -e COMMITGUARD_AGENT_KEYS=my-agent=<hash> ghcr.io/bharathg217/commitguard:<version>` and connect to `http://localhost:8080/mcp` with the header `Authorization: Bearer <key>`. (The container listens on all interfaces inside Docker, so it refuses to start without agent keys.)

## What is tested, and where

| Check | Linux | macOS | Windows |
|---|---|---|---|
| Full test suite (unit, fuzzing, regressions) | Python 3.11, 3.12, 3.13 on every push | 3.11, 3.12, 3.13 nightly and on manual runs | 3.12 on every push; all three nightly |
| Official MCP client SDK, stdio and HTTP | Every push | Nightly | Every push |
| MCP Inspector: strict tool-schema check, calls, refused writes, stdio and HTTP | Every push | | |
| Container (read-only, non-root, load test) | Every push | | |

The client configs above follow each tool's own documentation as of December 2026: [Claude Code](https://code.claude.com/docs/en/mcp), [Claude Desktop](https://modelcontextprotocol.io/docs/develop/connect-local-servers), [VS Code](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [Windsurf](https://docs.devin.ai/windsurf/plugins/cascade/mcp), [Zed](https://zed.dev/docs/ai/mcp), [Cline](https://docs.cline.bot/mcp/configuring-mcp-servers), [Continue](https://docs.continue.dev/customize/deep-dives/mcp). The Cursor layout (`.cursor/mcp.json`, `mcpServers`) is taken from a vendor guide, because Cursor's own page redirected while this was written. If a tool changes its format, please open an issue.
