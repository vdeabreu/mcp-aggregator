"""Remote aggregator: streamable HTTP + OAuth, for claude.ai custom connectors.

- every /mcp request needs an OAuth token (password page, see auth.py);
- tools and prompts come from the upstreams (aggregator.py), every call is logged
  with its argument names (the upstream logs the values);
- /oauth/callback finishes the one-time authorization of an upstream (upstream.py).
"""

import ipaddress
import logging
import os
from urllib.parse import urlsplit

import uvicorn
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

from . import config
from .aggregator import Aggregator
from .auth import DEFAULT_REDIRECT_URIS, SCOPE, PasswordOAuthProvider, _html, _page
from .upstream import UpstreamError, finish_login

# The mcp library configures the root logger first, so ours get their own handler.
_handler = logging.StreamHandler()
_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
_root = logging.getLogger("mcp-aggregator")
_root.addHandler(_handler)
_root.setLevel(logging.INFO)
_root.propagate = False
log = logging.getLogger("mcp-aggregator.server")


def _env_true(name: str, default: str = "") -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes")


def _check_listen_host(host: str) -> None:
    """The server speaks plain HTTP: it must sit behind a TLS reverse proxy on the same machine."""
    try:
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback and not _env_true("ALLOW_NON_LOOPBACK_LISTEN"):
        raise SystemExit(
            f"LISTEN_HOST={host!r} is not a loopback address. The server speaks plain HTTP; keep it on "
            "127.0.0.1 behind a reverse proxy, or set ALLOW_NON_LOOPBACK_LISTEN=true if a private "
            "container network isolates it."
        )


LISTEN_HOST = os.environ.get("LISTEN_HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8769"))
FORWARDED_ALLOW_IPS = os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1")
ALLOWED_REDIRECT_URIS = os.environ.get("ALLOWED_REDIRECT_URIS", ",".join(DEFAULT_REDIRECT_URIS)).split(",")

_check_listen_host(LISTEN_HOST)
if not os.environ.get("MCP_PASSWORD"):
    raise SystemExit("MCP_PASSWORD must be set")

PUBLIC_URL, store, upstreams = config.load()
provider = PasswordOAuthProvider(store, os.environ["MCP_PASSWORD"], PUBLIC_URL, ALLOWED_REDIRECT_URIS)

mcp = Aggregator(
    upstreams,
    extra_instructions=os.environ.get("EXTRA_INSTRUCTIONS", ""),
    name="mcp-aggregator",
    title=os.environ.get("SERVER_TITLE") or "MCP aggregator",
    auth_server_provider=provider,
    auth=AuthSettings(
        issuer_url=PUBLIC_URL,
        resource_server_url=f"{PUBLIC_URL}/mcp",
        validate_token_resource=False,
        required_scopes=[SCOPE],
        client_registration_options=ClientRegistrationOptions(
            enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]
        ),
        revocation_options=RevocationOptions(enabled=True),
    ),
)


@mcp.custom_route("/login", methods=["GET", "POST"])
async def login(request: Request):
    return await provider.login_page(request)


@mcp.custom_route(config.CALLBACK_PATH, methods=["GET"])
async def oauth_callback(request: Request):
    """Where an upstream sends the browser back after its password page (see mcp-aggregator-login)."""
    q = request.query_params
    if q.get("error"):
        store.delete("upstream_login", q.get("state", ""))
        log.warning("upstream authorization refused: %r", q.get("error")[:100])
        return _html(_page(f"Authorization refused: {q.get('error')[:100]}"), 400)
    try:
        name = await finish_login(store, mcp.upstreams, q.get("state", ""), q.get("code", ""))
    except UpstreamError as exc:
        log.warning("upstream callback failed: %s", exc)
        return _html(_page(f"Authorization failed: {exc}"[:300]), 400)
    await mcp.refresh_catalog(force=True)
    return _html(_page(f"{name} is connected. You can close this page."))


@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request):
    return JSONResponse({"status": "ok"})


def main() -> None:
    public_host = urlsplit(PUBLIC_URL).netloc
    app = mcp.streamable_http_app(
        host=LISTEN_HOST,
        transport_security=TransportSecuritySettings(
            allowed_hosts=[public_host, "localhost:*", "127.0.0.1:*"],
            allowed_origins=[PUBLIC_URL, "https://claude.ai", "http://localhost:*", "http://127.0.0.1:*"],
        ),
    )
    log.info("starting on %s:%d, public %s, upstreams %s", LISTEN_HOST, PORT, PUBLIC_URL, ", ".join(mcp.upstreams))
    uvicorn.run(app, host=LISTEN_HOST, port=PORT, proxy_headers=True, forwarded_allow_ips=FORWARDED_ALLOW_IPS)


if __name__ == "__main__":
    main()
