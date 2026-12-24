"""Configuration shared by the server and the login command (environment variables)."""

import os
from urllib.parse import urlsplit

from .store import Store, db_path
from .upstream import Upstream, parse_upstreams

CALLBACK_PATH = "/oauth/callback"


def public_url(value: str) -> str:
    """Base URL clients see: https, a host, no path (OAuth metadata and the Host check derive from it)."""
    url = urlsplit(value.strip().rstrip("/"))
    local = url.hostname in ("localhost", "127.0.0.1")
    if not url.hostname or url.path or url.query or (url.scheme != "https" and not (local and url.scheme == "http")):
        raise SystemExit(
            f"PUBLIC_URL={value!r} must be the server's public https URL without path, "
            "e.g. https://mcp-aggregator.example.com"
        )
    return f"{url.scheme}://{url.netloc}"


def upstreams(store: Store) -> list[Upstream]:
    try:
        return [Upstream(name, url, store) for name, url in parse_upstreams(os.environ.get("UPSTREAMS", "")).items()]
    except ValueError as exc:
        raise SystemExit(str(exc)) from None


def load() -> tuple[str, Store, list[Upstream]]:
    url = public_url(os.environ.get("PUBLIC_URL", ""))
    store = Store(db_path())
    return url, store, upstreams(store)
