"""The upstream MCP servers, and the OAuth client the aggregator uses to reach them.

An upstream protected by OAuth (like a claude.ai connector) is authorized once, by
hand: `mcp-aggregator-login <name>` registers the aggregator as a client of that
server and prints its authorization link; the owner opens it and types that
server's password; the server redirects to our /oauth/callback, which trades the
code for tokens (finish_login). From then on the aggregator refreshes the access
token itself. An upstream that answers without a token needs no login.

Refresh tokens usually rotate: the old one dies when it is used. Two refreshes at
once would kill each other's token, so each upstream refreshes under a lock and
re-reads the store first (another request, or a new login, may have refreshed it).
"""

import asyncio
import base64
import hashlib
import logging
import re
import secrets
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from .store import Store

log = logging.getLogger("mcp-aggregator.upstream")

CLIENT_NAME = "mcp-aggregator"
LOGIN_TTL = 600        # seconds to finish a login once the link is printed
REFRESH_MARGIN = 120   # refresh the access token when it has less than this left
HTTP_TIMEOUT = 30
NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")

TOKENS = "upstream_tokens"   # store kinds; never "access"/"refresh"/"code": those belong to auth.py
LOGIN = "upstream_login"


class NeedsLogin(Exception):
    """The upstream wants a token we don't have (or can't refresh any more)."""

    def __init__(self, name: str):
        super().__init__(f"Upstream {name!r} is not authorized: run `mcp-aggregator-login {name}` on the server.")


class UpstreamError(Exception):
    """An OAuth exchange with an upstream failed."""


def parse_upstreams(value: str) -> dict[str, str]:
    """UPSTREAMS="bring=http://127.0.0.1:8765/mcp,menu=http://127.0.0.1:8768/mcp" -> {name: url}."""
    upstreams: dict[str, str] = {}
    for item in filter(None, (part.strip() for part in value.split(","))):
        name, sep, url = (x.strip() for x in item.partition("="))
        if not sep or not NAME_RE.match(name):
            raise ValueError(f"UPSTREAMS entry {item!r}: expected name=url, name in lowercase letters, digits and _")
        if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).hostname:
            raise ValueError(f"UPSTREAMS entry {item!r}: {url!r} is not an http(s) URL")
        if name in upstreams:
            raise ValueError(f"UPSTREAMS: {name!r} appears twice")
        upstreams[name] = url
    if not upstreams:
        raise ValueError("UPSTREAMS is empty")
    return upstreams


@dataclass
class Upstream:
    name: str
    url: str
    store: Store
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    # --- connection -----------------------------------------------------------

    @asynccontextmanager
    async def connect(self) -> AsyncGenerator[Client, None]:
        """A fresh MCP session with the upstream (one per request: simple, and nothing goes stale)."""
        http = create_mcp_http_client(auth=_BearerAuth(self))
        async with http, Client(streamable_http_client(self.url, http_client=http), cache=None) as client:
            yield client

    # --- tokens ---------------------------------------------------------------

    def tokens(self) -> dict | None:
        return self.store.get(TOKENS, self.name)

    async def access_token(self) -> str | None:
        """A valid access token, refreshed if needed; None when this upstream was never authorized."""
        tokens = self.tokens()
        if not tokens:
            return None
        if tokens.get("access_expires_at", 0) - REFRESH_MARGIN > time.time():
            return tokens["access_token"]
        return await self.refresh(tokens["access_token"])

    async def refresh(self, stale: str | None) -> str:
        """Refresh unless someone already replaced the `stale` access token; returns the current one."""
        async with self.lock:
            tokens = self.tokens()
            if not tokens:
                raise NeedsLogin(self.name)
            fresh = tokens.get("access_expires_at", 0) - REFRESH_MARGIN > time.time()
            if tokens["access_token"] != stale and fresh:
                return tokens["access_token"]
            if not tokens.get("refresh_token"):
                raise NeedsLogin(self.name)
            data = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}
            try:
                answer = await _token_request(tokens["oauth"], data)
            except UpstreamError as exc:
                # A refused refresh token won't work later either: drop it so the error says "log in again".
                log.error("refresh failed for %s: %s; run mcp-aggregator-login %s", self.name, exc, self.name)
                self.store.delete(TOKENS, self.name)
                raise NeedsLogin(self.name) from exc
            self._save(tokens["oauth"], answer, previous=tokens)
            log.info("access token refreshed for %s", self.name)
            return answer["access_token"]

    def _save(self, oauth: dict, answer: dict, previous: dict | None = None) -> None:
        if not answer.get("access_token"):
            raise UpstreamError("token answer without access_token")
        self.store.put(TOKENS, self.name, {
            "oauth": oauth,
            "access_token": answer["access_token"],
            # Not "expires_at": the store purges rows whose expires_at passed, and the refresh token lives here.
            "access_expires_at": time.time() + float(answer.get("expires_in") or 3600),
            "refresh_token": answer.get("refresh_token") or (previous or {}).get("refresh_token"),
            "authorized_at": (previous or {}).get("authorized_at") or time.time(),
        })

    # --- login ----------------------------------------------------------------

    async def start_login(self, redirect_uri: str) -> str | None:
        """Register with the upstream's authorization server and return the link to open (None: no auth needed)."""
        async with httpx2.AsyncClient(timeout=HTTP_TIMEOUT) as http:
            meta = await discover(http, self.url)
            if meta is None:
                return None
            registration = {
                "client_name": CLIENT_NAME,
                "redirect_uris": [redirect_uri],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
            }
            if meta["scope"]:
                registration["scope"] = meta["scope"]
            if not meta.get("registration_endpoint"):
                raise UpstreamError("the authorization server offers no dynamic client registration")
            r = await http.post(meta["registration_endpoint"], json=registration)
            if r.status_code not in (200, 201):
                raise UpstreamError(f"client registration refused ({r.status_code}): {r.text[:300]}")
            client = r.json()

        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        state = secrets.token_urlsafe(32)
        oauth = {
            "token_endpoint": meta["token_endpoint"],
            "client_id": client["client_id"],
            "client_secret": client.get("client_secret"),
            "resource": meta["resource"],
        }
        self.store.put(LOGIN, state, {
            "upstream": self.name, "verifier": verifier, "redirect_uri": redirect_uri, "oauth": oauth,
            "expires_at": time.time() + LOGIN_TTL,
        })
        params = {
            "response_type": "code", "client_id": client["client_id"], "redirect_uri": redirect_uri,
            "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
        }
        if meta["scope"]:
            params["scope"] = meta["scope"]
        if meta["resource"]:
            params["resource"] = meta["resource"]
        return f"{meta['authorization_endpoint']}?{urlencode(params)}"


async def finish_login(store: Store, upstreams: dict[str, "Upstream"], state: str, code: str) -> str:
    """Trade the authorization code our callback received for tokens. Returns the upstream's name."""
    login = store.get(LOGIN, state) if state else None
    if not login or login["expires_at"] < time.time() or login["upstream"] not in upstreams:
        raise UpstreamError("unknown or expired login, start it again")
    store.delete(LOGIN, state)  # single use, whatever happens next
    upstream = upstreams[login["upstream"]]
    data = {
        "grant_type": "authorization_code", "code": code, "redirect_uri": login["redirect_uri"],
        "code_verifier": login["verifier"],
    }
    answer = await _token_request(login["oauth"], data)
    async with upstream.lock:
        upstream._save(login["oauth"], answer)
    log.info("upstream %s authorized", upstream.name)
    return upstream.name


async def discover(http: httpx2.AsyncClient, url: str) -> dict | None:
    """OAuth metadata of a protected MCP endpoint (RFC 9728 then RFC 8414), or None if it needs no token."""
    probe = await http.post(url, json={}, headers={"Accept": "application/json, text/event-stream"})
    if probe.status_code != 401:
        return None
    match = re.search(r'resource_metadata="([^"]+)"', probe.headers.get("www-authenticate", ""))
    if not match:
        raise UpstreamError("401 without resource_metadata: not an MCP OAuth server")
    r = await http.get(match.group(1))
    r.raise_for_status()
    resource = r.json()
    if not resource.get("authorization_servers"):
        raise UpstreamError("protected resource metadata names no authorization server")
    issuer = str(resource["authorization_servers"][0]).rstrip("/")
    parts = urlsplit(issuer)
    r = await http.get(f"{parts.scheme}://{parts.netloc}/.well-known/oauth-authorization-server{parts.path}")
    r.raise_for_status()
    meta = r.json()
    for key in ("authorization_endpoint", "token_endpoint"):
        if not _secure_url(meta.get(key, "")):
            raise UpstreamError(f"{key} must be an https URL (or http on localhost)")
    scopes = resource.get("scopes_supported") or meta.get("scopes_supported") or []
    return {**meta, "scope": " ".join(scopes), "resource": resource.get("resource")}


def _secure_url(url: str) -> bool:
    parts = urlsplit(url)
    return bool(parts.hostname) and (
        parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1"))
    )


async def _token_request(oauth: dict, data: dict) -> dict:
    data = {**data, "client_id": oauth["client_id"]}
    if oauth.get("client_secret"):
        data["client_secret"] = oauth["client_secret"]
    if oauth.get("resource"):
        data["resource"] = oauth["resource"]
    async with httpx2.AsyncClient(timeout=HTTP_TIMEOUT) as http:
        try:
            r = await http.post(oauth["token_endpoint"], data=data)
        except httpx2.HTTPError as exc:
            raise UpstreamError(f"token endpoint unreachable: {exc!r}") from exc
    if r.status_code != 200:
        raise UpstreamError(f"token request refused ({r.status_code}): {r.text[:300]}")
    return r.json()


class _BearerAuth(httpx2.Auth):
    """Adds the upstream's access token; on a 401, refreshes once and replays the request."""

    requires_request_body = True

    def __init__(self, upstream: Upstream):
        self.upstream = upstream

    async def async_auth_flow(self, request: httpx2.Request) -> AsyncGenerator[httpx2.Request, httpx2.Response]:
        await request.aread()
        token = await self.upstream.access_token()
        if token:
            request.headers["Authorization"] = f"Bearer {token}"
        response = yield request
        if response.status_code != 401:
            return
        if token is None:
            raise NeedsLogin(self.upstream.name)
        request.headers["Authorization"] = f"Bearer {await self.upstream.refresh(token)}"
        response = yield request
        if response.status_code == 401:
            raise NeedsLogin(self.upstream.name)
