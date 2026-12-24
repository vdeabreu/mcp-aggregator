# AGENTS.md

Notes for coding agents (and humans) working on this repository. The README covers
what the project does and how to set it up; this file covers what to keep in mind
when changing it.

## Layout

- `src/mcp_aggregator/aggregator.py`: `Aggregator`, an `MCPServer` whose list /
  call handlers for tools and prompts are replaced by relays to the upstreams.
  It overrides private `MCPServer` methods (`_handle_list_tools`,
  `_handle_call_tool`, `_tool_input_schema`, `_handle_list_prompts`,
  `_handle_get_prompt`) and sets `_lowlevel_server.instructions`: that is why
  `mcp` is pinned. Check them again when bumping the SDK.
- `src/mcp_aggregator/upstream.py`: upstream configuration, OAuth client
  (discovery, registration, PKCE login, refresh) and the `httpx2.Auth` that adds
  the bearer token and refreshes on a 401.
- `src/mcp_aggregator/login.py`: the `mcp-aggregator-login` command.
- `src/mcp_aggregator/server.py`: remote HTTP server (OAuth, `/oauth/callback`).
  `config.py`: environment shared by the server and the login command.
- `src/mcp_aggregator/auth.py`, `store.py`: copied from menu-mcp (itself from
  bring-mcp and proton-mcp). A security fix in one probably applies to the others.

## Commands

```bash
pip install -e ".[dev]"
pytest
ruff check .
docker build -t mcp-aggregator .
```

`server.py` reads its configuration at import time, so `tests/test_server.py`
imports it in a subprocess. `tests/test_aggregator.py` uses in-process
`MCPServer` instances as upstreams.

## Invariants: don't break these

- **Relay, don't reinterpret.** Tool results (errors included) go back as the
  upstream sent them; only the SDK's own `io.modelcontextprotocol/` meta stamps
  are dropped. Names stay the upstream's unless two upstreams share one.
- **One refresh at a time per upstream.** Refresh tokens rotate: refresh under
  `Upstream.lock`, re-read the store first, and only replace the token the
  caller saw (`refresh(stale)`). A refused refresh deletes the tokens so the
  error says to log in again.
- **Upstream tokens are not named `expires_at`.** `Store.purge_expired()`
  deletes rows whose `expires_at` passed; the refresh token lives in that row.
  Store kinds `upstream_tokens` / `upstream_login` never mix with auth.py's
  `client` / `access` / `refresh` / `code`.
- **The callback only finishes logins we started**: random single-use `state`,
  10-minute lifetime, PKCE verifier kept server side.
- **OAuth endpoints of an upstream must be https** (http only on localhost).
- **Errors are readable, internals aren't**: an upstream failure becomes an
  `is_error` result naming the upstream; details go to the log.
- **Private data directory** (0700) and SQLite file (0600): it holds tokens.
- **Remote hardening** as in bring-mcp: loopback listen unless
  `ALLOW_NON_LOOPBACK_LISTEN=true`, 20+ character `MCP_PASSWORD`, claude.ai
  redirect URIs only, `FORWARDED_ALLOW_IPS` never `"*"`.

## Conventions

- Python 3.12+, ruff with line length 120. Code and docs in English.
- A new environment variable goes in the README table and `.env.example`.
- Add a test with each change.
- Keep the repo generic: no personal domains, IPs, host names or user data
  (use `mcp-aggregator.example.com`).
