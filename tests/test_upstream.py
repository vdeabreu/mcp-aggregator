"""Upstream configuration, token refresh and login completion (the token endpoint is faked)."""

import asyncio
import time

import pytest

from mcp_aggregator import upstream as up
from mcp_aggregator.store import Store
from mcp_aggregator.upstream import LOGIN, TOKENS, NeedsLogin, Upstream, UpstreamError, finish_login, parse_upstreams

OAUTH = {"token_endpoint": "https://up.example.com/token", "client_id": "c1", "client_secret": "s", "resource": None}


def test_parse_upstreams():
    assert parse_upstreams(" a=http://127.0.0.1:1/mcp , b_2=https://b.example.com/mcp ") == {
        "a": "http://127.0.0.1:1/mcp", "b_2": "https://b.example.com/mcp"
    }
    for bad in ("", "a", "A=http://x/mcp", "a=ftp://x", "a=http://x/mcp,a=http://y/mcp", "a b=http://x"):
        with pytest.raises(ValueError):
            parse_upstreams(bad)


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "s.sqlite")


def _authorize(store, expires_in_from_now):
    store.put(TOKENS, "menu", {
        "oauth": OAUTH, "access_token": "a0", "access_expires_at": time.time() + expires_in_from_now,
        "refresh_token": "r0", "authorized_at": 1,
    })


def test_valid_token_is_used_as_is(store, monkeypatch):
    _authorize(store, 3000)
    monkeypatch.setattr(up, "_token_request", None)  # must not be called
    assert asyncio.run(Upstream("menu", "http://x/mcp", store).access_token()) == "a0"


def test_no_token_means_no_auth(store):
    assert asyncio.run(Upstream("menu", "http://x/mcp", store).access_token()) is None


def test_expiring_token_is_refreshed_once_even_when_asked_concurrently(store, monkeypatch):
    _authorize(store, 10)
    calls = []

    async def fake(oauth, data):
        calls.append(data)
        await asyncio.sleep(0.05)
        return {"access_token": f"a{len(calls)}", "refresh_token": f"r{len(calls)}", "expires_in": 3600}

    monkeypatch.setattr(up, "_token_request", fake)
    u = Upstream("menu", "http://x/mcp", store)

    async def go():
        return await asyncio.gather(*(u.access_token() for _ in range(5)))

    assert asyncio.run(go()) == ["a1"] * 5
    assert calls == [{"grant_type": "refresh_token", "refresh_token": "r0"}]
    saved = store.get(TOKENS, "menu")
    assert saved["refresh_token"] == "r1" and saved["authorized_at"] == 1
    assert store.purge_expired() is None and store.get(TOKENS, "menu")  # never purged as "expired"


def test_401_refresh_only_replaces_the_stale_token(store, monkeypatch):
    _authorize(store, 3000)

    async def fake(oauth, data):
        return {"access_token": "a1", "expires_in": 3600}  # no new refresh token: keep the old one

    monkeypatch.setattr(up, "_token_request", fake)
    u = Upstream("menu", "http://x/mcp", store)
    assert asyncio.run(u.refresh("a0")) == "a1"
    assert store.get(TOKENS, "menu")["refresh_token"] == "r0"
    assert asyncio.run(u.refresh("a0")) == "a1"  # someone else already refreshed: no new request


def test_refused_refresh_asks_for_login(store, monkeypatch):
    _authorize(store, 10)

    async def fake(oauth, data):
        raise UpstreamError("token request refused (400): invalid_grant")

    monkeypatch.setattr(up, "_token_request", fake)
    with pytest.raises(NeedsLogin, match="mcp-aggregator-login menu"):
        asyncio.run(Upstream("menu", "http://x/mcp", store).access_token())
    assert store.get(TOKENS, "menu") is None


def test_finish_login(store, monkeypatch):
    sent = []

    async def fake(oauth, data):
        sent.append(data)
        return {"access_token": "A", "refresh_token": "R", "expires_in": 3600}

    monkeypatch.setattr(up, "_token_request", fake)
    u = Upstream("menu", "http://x/mcp", store)
    store.put(LOGIN, "st", {"upstream": "menu", "verifier": "v", "redirect_uri": "https://agg/cb", "oauth": OAUTH,
                            "expires_at": time.time() + 60})
    assert asyncio.run(finish_login(store, {"menu": u}, "st", "code1")) == "menu"
    assert sent[0]["code_verifier"] == "v" and sent[0]["code"] == "code1"
    assert store.get(TOKENS, "menu")["access_token"] == "A"
    with pytest.raises(UpstreamError):  # single use
        asyncio.run(finish_login(store, {"menu": u}, "st", "code1"))


def test_expired_or_unknown_login_is_refused(store):
    u = Upstream("menu", "http://x/mcp", store)
    store.put(LOGIN, "old", {"upstream": "menu", "verifier": "v", "redirect_uri": "r", "oauth": OAUTH,
                             "expires_at": time.time() - 1})
    for state in ("old", "nope", ""):
        with pytest.raises(UpstreamError):
            asyncio.run(finish_login(store, {"menu": u}, state, "c"))


def test_endpoints_must_be_https():
    assert up._secure_url("https://a.example.com/token")
    assert up._secure_url("http://127.0.0.1:8768/token")
    assert not up._secure_url("http://a.example.com/token")
    assert not up._secure_url("javascript:alert(1)")
