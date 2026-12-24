# mcp-aggregator

[![CI](https://github.com/vdeabreu/mcp-aggregator/actions/workflows/ci.yml/badge.svg)](https://github.com/vdeabreu/mcp-aggregator/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/vdeabreu/mcp-aggregator/blob/main/LICENSE)

Combine several remote [MCP](https://modelcontextprotocol.io) servers behind one
OAuth-protected endpoint, for MCP clients limited to a single connector (such as
a free claude.ai account, which allows one custom connector).

```
claude.ai ──OAuth──► mcp-aggregator ──OAuth──► shopping-list server
                                     └─OAuth──► meal-planner server
```

The upstream servers stay as they are: separate projects, separate deployments,
still usable directly. The aggregator connects to each of them as an ordinary
OAuth client and re-exposes their tools and prompts. It was written for
[bring-mcp](https://github.com/vdeabreu/bring-mcp) and
[menu-mcp](https://github.com/vdeabreu/menu-mcp), and works with any
streamable-HTTP MCP server that uses the MCP authorization spec (OAuth with
dynamic client registration) or no authorization at all.

## What it does

- **Tools and prompts** of every upstream, under their own names, because each
  server's instructions refer to them. If two upstreams share a name, both are
  prefixed with the upstream's name (`shopping_status`, `menu_status`).
- **Instructions**: the upstreams' instructions, one section each, plus your own
  (`EXTRA_INSTRUCTIONS`, e.g. who uses this connector).
- **Calls** are relayed as is: the upstream's result, errors included. Each call
  is logged with the tool and its argument names (the upstream logs the values).
- **Upstream tokens** are refreshed automatically. Refresh tokens that rotate
  stay alive as long as the connector is used.
- **Resilience**: the catalog is cached for 5 minutes. An upstream that is down
  keeps its tools listed, and calls to it fail with a readable message. An
  upstream that lost its authorization says which command fixes it.

Not relayed: resources, completions, sampling, elicitation and notifications.

## Setup (Docker)

1. **Configure.** `cp .env.example .env && chmod 600 .env`, then set:

   | Variable | Meaning |
   | --- | --- |
   | `UPSTREAMS` | `name=url,…`: the servers to combine, at a URL the aggregator reaches directly (e.g. `http://127.0.0.1:8768/mcp`) |
   | `MCP_PASSWORD` | Password of the aggregator's own OAuth page (20+ characters) |
   | `PUBLIC_URL` | Public base URL of the aggregator, e.g. `https://mcp-aggregator.example.com` |
   | `EXTRA_INSTRUCTIONS` | Optional text added to the instructions |
   | `SERVER_TITLE` | Optional title shown by clients (default `MCP aggregator`) |
   | `PORT`, `LISTEN_HOST` | Default `8769`, `127.0.0.1` |
   | `FORWARDED_ALLOW_IPS` | Proxies trusted for `X-Forwarded-For` (default `127.0.0.1`, never `*`) |
   | `ALLOWED_REDIRECT_URIS` | Redirect URIs a client may register (default: claude.ai's callback) |

2. **Let each OAuth upstream accept the aggregator as a client.** Its callback is
   `<PUBLIC_URL>/oauth/callback`. For bring-mcp and menu-mcp, add it to their
   `ALLOWED_REDIRECT_URIS` (keep claude.ai's callbacks there too):

   ```
   ALLOWED_REDIRECT_URIS=https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback,https://mcp-aggregator.example.com/oauth/callback
   ```

3. **Start it** behind a TLS reverse proxy (`deploy/apache`, `deploy/caddy`):

   ```bash
   mkdir -m 700 data   # before the first start, or Docker creates it owned by root
   docker compose up -d --build
   ```

   The container uses the host network, so `127.0.0.1:<port>` in `UPSTREAMS` is
   the host's loopback.

4. **Authorize each upstream, once:**

   ```bash
   docker compose exec mcp-aggregator mcp-aggregator-login menu
   ```

   It prints a link. Open it, type **that upstream's** password, and you are sent
   back to the aggregator, which stores the tokens. `mcp-aggregator-login --status`
   shows where each upstream stands.

5. **Add the connector** in claude.ai: `<PUBLIC_URL>/mcp`, then the aggregator's
   password.

## Security

- `/mcp` needs an OAuth token from the aggregator's own password page (same
  hardened provider as bring-mcp and menu-mcp: claude.ai redirect URIs only,
  capped clients, lockout after wrong passwords, a page that can't be framed).
  The sample reverse-proxy configs also restrict `/mcp` to Anthropic's outbound
  addresses.
- Whoever holds the aggregator's password gets every upstream's tools: give it
  only to people you would give each upstream's password to.
- Upstream tokens live in the SQLite file in `DATA_DIR` (directory 0700, file
  0600). To revoke the aggregator's access to an upstream, revoke it on the
  upstream, or stop the aggregator and delete that file.
- `/oauth/callback` only accepts a login started by `mcp-aggregator-login` in
  the last 10 minutes (random single-use state, PKCE).
- The upstreams see the aggregator, not the end user. Use `EXTRA_INSTRUCTIONS`
  to tell the model who the user is if an upstream needs it.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check .
```

## License

MIT
