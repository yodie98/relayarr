# Relayarr MCP server

Let any MCP-capable AI client audit and configure Relayarr on the
operator's behalf. Every MCP tool call goes through the gateway Admin API
(no direct DB access) and is audit-logged with the authenticated principal
(`admin-key`, password session, OIDC user, or the presented named API key
`apikey:<name>` / `apikey-read:<name>`).

Relayarr supports two distinct ways to run MCP:

1. **Built-in gateway endpoint (`POST /mcp` on the admin port, `8790`)** — recommended for remote/HTTP clients. Served directly by the running `relayarr` container when enabled in Settings.
2. **Standalone `relayarr mcp` process** — for local stdio clients (Claude Desktop, Cursor, CLI agents) or an optional separate Streamable HTTP process (`MCP_TRANSPORT=streamable-http`, default `127.0.0.1:8788`).

---

## Mode 1: Built-in gateway MCP (`POST /mcp` on port `8790`)

The gateway serves `POST /mcp` on the **admin UI port** (`8790` in [`compose.yaml`](../compose.yaml)). It is **off by default** and returns `404` until enabled in Settings. The Seerr data port (`8791`) never serves `/mcp`. A reverse proxy should forward `/mcp` to the same backend as `/admin` (`http://relayarr:8790`).

Clients authenticate with a static Bearer token (a Relayarr API key or the master admin key):

```bash
curl -X POST https://your-host.example.com/mcp \
  -H "Authorization: Bearer $RELAYARR_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-03-26","capabilities":{},
        "clientInfo":{"name":"my-client","version":"1.0"}}}'
```

### OpenCode

```jsonc
{
  "mcp": {
    "servers": {
      "relayarr": {
        "type": "remote",
        "url": "https://your-host.example.com/mcp",
        "oauth": false,
        "headers": {
          "Authorization": "Bearer {env:RELAYARR_ADMIN_KEY}"
        }
      }
    }
  }
}
```

Relayarr's HTTP MCP uses a static Bearer token (not an OAuth flow), so `"oauth": false` plus the `Authorization` header is the right shape.

---

## Mode 2: Standalone `relayarr mcp` process

The standalone subcommand runs outside the gateway container and talks to the gateway's Admin API over HTTP using `RELAYARR_ADMIN_BASE_URL` and `RELAYARR_ADMIN_KEY` (or `RELAYARR_ADMIN_KEY_FILE`, read with the same owner, mode, and symlink checks as the gateway).

### Stdio (local clients — Claude Desktop, Cursor, CLI agents)

Default transport (`MCP_TRANSPORT=stdio`):

```json
{
  "mcpServers": {
    "relayarr": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "-e", "RELAYARR_ADMIN_BASE_URL", "-e", "RELAYARR_ADMIN_KEY", "ghcr.io/yodie98/relayarr:latest", "mcp"],
      "env": {
        "RELAYARR_ADMIN_BASE_URL": "https://relayarr.example.com",
        "RELAYARR_ADMIN_KEY": "<admin-key>"
      }
    }
  }
}
```

### Standalone Streamable HTTP (`MCP_TRANSPORT=streamable-http`)

Set `MCP_TRANSPORT=streamable-http` to run `relayarr mcp` as a separate HTTP server. It binds to `127.0.0.1:8788` by default (`MCP_HOST`, `MCP_PORT`) and serves `POST /mcp` and `GET /healthz`. Set `MCP_HOST=0.0.0.0` only when another container or trusted network host must reach it, and restrict access to intended clients. (The `relayarr --tcp-check [host:port]` helper also defaults to `127.0.0.1:8788`.)

---

## API keys (recommended over the master admin key)

Besides the master admin key, the gateway accepts named API keys
(`rly_…`, shown once at creation, stored only as hashes in
`$RELAYARR_STATE_DIR/api-keys.json`). Create them in the Admin UI or via
`relayarr_api_key_create`. Each key has an access level: `full` (any admin
operation) or `read` (GET endpoints only — enforced by the Admin API).
Keys work anywhere the admin key does: `X-Relayarr-Admin-Key`,
`Authorization: Bearer` on the Admin API, and as the Bearer token for
`/mcp`. Rotate with `relayarr_api_key_rotate` (by id) or
`relayarr_api_key_rotate_current` (the calling client's own key); revoke
with `relayarr_api_key_revoke`. The master admin key keeps working
unchanged for break-glass and the web UI.

## Tools

Read-only: `relayarr_status`, `relayarr_setup_check`, `relayarr_audit`
(kind/method/caller/text filters), `relayarr_api_key_list`,
`relayarr_api_key_current`, `relayarr_settings_get`,
`relayarr_settings_test`, `relayarr_rules_list`, `relayarr_preview`,
`relayarr_profiles`, `relayarr_search_*` (Sonarr series, Radarr movie;
person and company names are typed, and those searches return no results).

Changes: `relayarr_settings_save` (validated patch; hot-reloads live
automatically), `relayarr_rule_create`, `relayarr_rule_update`,
`relayarr_rules_replace`, `relayarr_notify_test` (sends a test
notification), `relayarr_api_key_create` (returns the plaintext key once),
`relayarr_api_key_rotate` (by id; old key dies immediately),
`relayarr_api_key_rotate_current` (rolls the calling client's own key).

Destructive: `relayarr_rule_delete`, `relayarr_reload_gateway` (and its
alias `relayarr_restart_gateway`, which hot-reloads the live runtime in
place), `relayarr_change_password`.

Settings, routing, and rules semantics are identical to the web UI — see
`docs/admin.md`. There is no direct database access and no bulk-apply
endpoint: rule *previews* are read-only by design.

## Security

Named API keys are the recommended MCP credential (full or read-only,
revocable in Settings; the master admin key also works as break-glass).
Treat MCP clients like operators: keep keys in env/secret stores, expose
`/mcp` only on trusted networks, and rotate or revoke keys if one leaks.
MCP calls appear in the audit log with the authenticated principal.
