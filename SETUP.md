# Setup & Client Connection Guide

Connect any MCP-compatible AI agent or IDE (**Claude Desktop**, **Cursor**, **VS Code**, CLI agents, or custom clients) to `mcp-secure-gateway`.

---

## 1. Local Developer Connection (Stdio Transport)

`stdio` runs as a trusted local subprocess and does **not** use HTTP Bearer authentication (`MCP_AUTH_TOKEN` is ignored in stdio mode).

Add this configuration to your client configuration file:

- **macOS (Claude Desktop)**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux (Claude Desktop)**: `~/.config/Claude/claude_desktop_config.json`
- **Windows (Claude Desktop)**: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "secure-gateway": {
      "command": "/path/to/mcp-secure-gateway/.venv/bin/python",
      "args": ["-m", "app.server"],
      "cwd": "/path/to/mcp-secure-gateway",
      "env": {
        "MCP_TRANSPORT": "stdio",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

---

## 2. Remote / Network Connection (Streamable HTTP Transport)

Configure `MCP_AUTH_TOKEN` before launching HTTP mode so `/mcp` requests enforce fail-closed Bearer token authentication (copy `.env.example` or export `MCP_AUTH_TOKEN` — always replace the placeholder token in real deployments):

```bash
cp .env.example .env   # edit MCP_AUTH_TOKEN to a strong random secret
uv run python -m app.server
```

Or pass it directly via environment variables:

```bash
MCP_TRANSPORT=streamable-http \
MCP_AUTH_TOKEN=dev-secret-token-change-in-production \
uv run python -m app.server
```

Auth & transport guardrails:
- **Configured `MCP_AUTH_TOKEN`**: Every `/mcp` request requires `Authorization: Bearer <token>` (missing/invalid credentials return HTTP `401`). Strict `Host` (`421`) and `Origin` (`403`) DNS-rebinding checks remain active.
- **`ENVIRONMENT=production` or non-loopback `MCP_HOST` (e.g., `0.0.0.0`)**: Startup fails closed if `MCP_AUTH_TOKEN` is unset, blank, or contains control characters.
- **Local loopback development (`127.0.0.1` / `localhost`, `ENVIRONMENT=development`)**: Omitting `MCP_AUTH_TOKEN` logs a warning and runs without Bearer auth on loopback only (Host/Origin protection remains active).
- **`GET /health`**: Remains unauthenticated for load balancer and container liveness probes.

Connect your client using Streamable HTTP (`/mcp`):

```json
{
  "mcpServers": {
    "secure-gateway": {
      "url": "http://127.0.0.1:8000/mcp",
      "headers": {
        "Authorization": "Bearer dev-secret-token-change-in-production"
      }
    }
  }
}
```

---

## 3. Docker Deployment

`docker-compose.yml` runs with `ENVIRONMENT=production` and `MCP_HOST=0.0.0.0`, so `MCP_AUTH_TOKEN` is **required** (the container fails closed without it). Create `.env` from `.env.example` or export `MCP_AUTH_TOKEN`, then start Compose:

```bash
MCP_AUTH_TOKEN=replace-with-strong-secret docker compose up -d
```

Check health (liveness probe does not require Bearer auth):
```bash
curl -s http://127.0.0.1:8000/health
```
```json
{"status": "healthy", "service": "mcp-secure-gateway"}
```
