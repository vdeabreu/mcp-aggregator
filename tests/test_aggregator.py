"""Aggregation: upstreams are in-process MCPServer instances."""

import asyncio
from contextlib import asynccontextmanager

import pytest
from mcp import Client
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from mcp_aggregator.aggregator import Aggregator
from mcp_aggregator.store import Store
from mcp_aggregator.upstream import NeedsLogin, Upstream


def _shop() -> MCPServer:
    s = MCPServer("shop", title="Shopping", instructions="Use add_items to add things.")

    @s.tool()
    def add_items(items: list[str]) -> str:
        """Add items."""
        return f"added {len(items)}"

    @s.tool()
    def status() -> str:
        return "shop ok"

    @s.prompt()
    def weekly() -> str:
        return "do the weekly shopping"

    return s


def _menu() -> MCPServer:
    s = MCPServer("menu", instructions="Plan with set_meals.")

    @s.tool()
    def set_meals(day: str) -> dict:
        return {"planned": day}

    @s.tool()
    def status() -> str:
        return "menu ok"

    @s.tool()
    def broken() -> str:
        raise ToolError("no such week")

    return s


class FakeUpstream(Upstream):
    def __init__(self, name, server, store):
        super().__init__(name, f"http://{name}.invalid/mcp", store)
        self.server, self.down, self.needs_login = server, False, False

    @asynccontextmanager
    async def connect(self):
        if self.needs_login:
            raise NeedsLogin(self.name)
        if self.down:
            raise ConnectionError("connection refused")
        async with Client(self.server, cache=None) as client:
            yield client


@pytest.fixture
def setup(tmp_path):
    store = Store(tmp_path / "s.sqlite")
    shop, menu = FakeUpstream("shop", _shop(), store), FakeUpstream("menu", _menu(), store)
    agg = Aggregator([shop, menu], extra_instructions="The user is Alex.", name="agg")
    return agg, shop, menu


def run(coro):
    return asyncio.run(coro)



def test_tools_are_merged_and_shared_names_prefixed(setup):
    agg, _, _ = setup

    async def go():
        async with Client(agg, cache=None) as c:
            return sorted(t.name for t in (await c.list_tools()).tools)

    assert run(go()) == ["add_items", "broken", "menu_status", "set_meals", "shop_status"]


def test_calls_are_routed(setup):
    agg, _, _ = setup

    async def go():
        async with Client(agg, cache=None) as c:
            await c.list_tools()
            a = await c.call_tool("add_items", {"items": ["milk", "eggs"]})
            b = await c.call_tool("menu_status", {})
            m = await c.call_tool("set_meals", {"day": "2026-12-28"})
            return a, b, m

    a, b, m = run(go())
    assert a.content[0].text == "added 2" and b.content[0].text == "menu ok"
    assert "2026-12-28" in m.content[0].text and not m.is_error
    # The result carries the aggregator's identity, not the upstream's.
    assert (m.meta or {}).get("io.modelcontextprotocol/serverInfo", {}).get("name", "agg") == "agg"


def test_upstream_tool_errors_are_relayed(setup):
    agg, _, _ = setup

    async def go():
        async with Client(agg, cache=None) as c:
            await c.list_tools()
            return await c.call_tool("broken", {})

    r = run(go())
    assert r.is_error and "no such week" in r.content[0].text


def test_instructions_combine_upstreams(setup):
    agg, _, _ = setup

    async def go():
        await agg.refresh_catalog()
        async with Client(agg, cache=None) as c:
            return c.instructions

    text = run(go())
    assert "## shop (Shopping)" in text and "Use add_items" in text and "Plan with set_meals" in text
    assert "The user is Alex." in text and "status" in text  # the renamed name is explained


def test_prompts_are_relayed(setup):
    agg, _, _ = setup

    async def go():
        async with Client(agg, cache=None) as c:
            names = [p.name for p in (await c.list_prompts()).prompts]
            return names, await c.get_prompt("weekly")

    names, prompt = run(go())
    assert names == ["weekly"] and "weekly shopping" in prompt.messages[0].content.text


def test_unreachable_upstream_keeps_its_tools_and_fails_readably(setup):
    agg, shop, _ = setup

    async def go():
        await agg.refresh_catalog()
        shop.down = True
        await agg.refresh_catalog(force=True)
        async with Client(agg, cache=None) as c:
            names = [t.name for t in (await c.list_tools()).tools]
            return names, await c.call_tool("add_items", {"items": ["x"]})

    names, r = run(go())
    assert "add_items" in names
    assert r.is_error and "shop server could not be reached" in r.content[0].text


def test_missing_login_says_how_to_fix(setup):
    agg, _, menu = setup

    async def go():
        await agg.refresh_catalog()
        menu.needs_login = True
        async with Client(agg, cache=None) as c:
            return await c.call_tool("set_meals", {"day": "x"})

    r = run(go())
    assert r.is_error and "mcp-aggregator-login menu" in r.content[0].text


def test_upstream_never_reached_simply_has_no_tools(setup):
    agg, shop, _ = setup
    shop.down = True

    async def go():
        async with Client(agg, cache=None) as c:
            return sorted(t.name for t in (await c.list_tools()).tools)

    assert run(go()) == ["broken", "set_meals", "status"]


def test_unknown_tool(setup):
    agg, _, _ = setup

    async def go():
        async with Client(agg, cache=None) as c:
            return await c.call_tool("nope", {})

    r = run(go())
    assert r.is_error and "Unknown tool" in r.content[0].text
