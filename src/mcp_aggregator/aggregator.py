"""An MCP server whose tools and prompts are those of its upstreams.

The catalog (tools, prompts, instructions of every upstream) is fetched on demand
and kept CATALOG_TTL seconds. Names stay as the upstream wrote them, because its
instructions refer to them; a name two upstreams share is prefixed with the
upstream's name on both sides (`bring_add_items`). An upstream that can't be
reached keeps its last known entries, so a short outage doesn't make its tools
vanish from a conversation; calls to it then fail with a readable error.
"""

import asyncio
import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from mcp.server.context import ServerRequestContext
from mcp.server.mcpserver import MCPServer
from mcp_types import (
    CallToolRequestParams,
    CallToolResult,
    GetPromptRequestParams,
    GetPromptResult,
    ListPromptsResult,
    ListToolsResult,
    PaginatedRequestParams,
    Prompt,
    TextContent,
    Tool,
)

from .upstream import NeedsLogin, Upstream

log = logging.getLogger("mcp-aggregator.server")

CATALOG_TTL = 300
SDK_META_PREFIX = "io.modelcontextprotocol/"
MAX_PAGES = 20  # listing pages read per upstream, against a server that never stops paginating


@dataclass
class Catalog:
    """What one upstream offers."""

    tools: list[Tool] = field(default_factory=list)
    prompts: list[Prompt] = field(default_factory=list)
    instructions: str | None = None
    title: str | None = None
    fetched_at: float = 0.0


class Aggregator(MCPServer):
    def __init__(self, upstreams: list[Upstream], *, extra_instructions: str = "", **kwargs: Any):
        super().__init__(**kwargs)
        self.upstreams = {u.name: u for u in upstreams}
        self.extra_instructions = extra_instructions.strip()
        self.catalogs: dict[str, Catalog] = {u.name: Catalog() for u in upstreams}
        self.tool_routes: dict[str, tuple[Upstream, Tool]] = {}
        self.prompt_routes: dict[str, tuple[Upstream, Prompt]] = {}
        self._refresh_lock = asyncio.Lock()
        self._rebuild()

    # --- catalog --------------------------------------------------------------

    async def refresh_catalog(self, force: bool = False) -> None:
        async with self._refresh_lock:
            oldest = time.time() - CATALOG_TTL
            stale = [u for u in self.upstreams.values() if force or self.catalogs[u.name].fetched_at < oldest]
            if not stale:
                return
            await asyncio.gather(*(self._fetch(u) for u in stale))
            self._rebuild()

    async def _fetch(self, upstream: Upstream) -> None:
        try:
            async with upstream.connect() as client:
                caps = client.server_capabilities
                tools = await _all_pages(client.list_tools, "tools") if caps.tools else []
                prompts = await _all_pages(client.list_prompts, "prompts") if caps.prompts else []
                info = client.server_info
                self.catalogs[upstream.name] = Catalog(
                    tools, prompts, client.instructions, info.title if info else None, time.time()
                )
        except Exception as exc:
            # Keep the previous entries; retry at the next listing rather than at every call.
            self.catalogs[upstream.name].fetched_at = time.time() - CATALOG_TTL + 30
            log.warning("could not list %s: %s", upstream.name, _reason(exc))

    def _rebuild(self) -> None:
        tool_counts = Counter(t.name for c in self.catalogs.values() for t in c.tools)
        prompt_counts = Counter(p.name for c in self.catalogs.values() for p in c.prompts)
        tool_routes: dict[str, tuple[Upstream, Tool]] = {}
        prompt_routes: dict[str, tuple[Upstream, Prompt]] = {}
        for name, catalog in self.catalogs.items():
            upstream = self.upstreams[name]
            for tool in catalog.tools:
                tool_routes[_exposed(name, tool.name, tool_counts)] = (upstream, tool)
            for prompt in catalog.prompts:
                prompt_routes[_exposed(name, prompt.name, prompt_counts)] = (upstream, prompt)
        self.tool_routes, self.prompt_routes = tool_routes, prompt_routes
        self.renamed = sorted(
            {n for n, c in tool_counts.items() if c > 1} | {n for n, c in prompt_counts.items() if c > 1}
        )
        # Read by every new session's initialize/discover.
        self._lowlevel_server.instructions = self._instructions()

    def _instructions(self) -> str:
        names = ", ".join(self.upstreams)
        parts = [
            f"This connector combines several MCP servers ({names}). Their own instructions follow, one section "
            "each; they apply to that server's tools."
        ]
        if self.renamed:
            parts.append(
                "Tools or prompts that several servers share are prefixed with the server's name "
                f"(<server>_<name>): {', '.join(self.renamed)}. Read the instructions below with that in mind."
            )
        if self.extra_instructions:
            parts.append(self.extra_instructions)
        for name, catalog in self.catalogs.items():
            title = f" ({catalog.title})" if catalog.title else ""
            parts.append(f"## {name}{title}\n\n{catalog.instructions or 'No instructions.'}")
        return "\n\n".join(parts)

    # --- MCP handlers (replace MCPServer's own registries) ----------------------

    async def _handle_list_tools(self, ctx: ServerRequestContext, params: PaginatedRequestParams | None):
        await self.refresh_catalog()
        return ListToolsResult(tools=[tool.model_copy(update={"name": n}) for n, (_, tool) in self.tool_routes.items()])

    def _tool_input_schema(self, name: str) -> dict[str, Any] | None:
        route = self.tool_routes.get(name)
        return route[1].input_schema if route else None

    async def _handle_call_tool(self, ctx: ServerRequestContext, params: CallToolRequestParams) -> CallToolResult:
        route = self.tool_routes.get(params.name)
        if route is None:
            await self.refresh_catalog(force=True)
            route = self.tool_routes.get(params.name)
        if route is None:
            return _error(f"Unknown tool: {params.name}")
        upstream, tool = route
        log.info("call %s -> %s.%s keys=%s", params.name, upstream.name, tool.name, sorted(params.arguments or {}))
        try:
            async with upstream.connect() as client:
                result = await client.call_tool(tool.name, params.arguments or {})
        except Exception as exc:
            log.warning("call %s failed: %s", params.name, _reason(exc))
            return _error(_user_message(upstream, exc))
        if not isinstance(result, CallToolResult):
            return _error(f"{upstream.name} answered {tool.name} with a result this aggregator can't relay.")
        if result.meta:  # the upstream's own protocol stamps (serverInfo...) describe it, not us
            meta = {k: v for k, v in result.meta.items() if not k.startswith(SDK_META_PREFIX)}
            result = result.model_copy(update={"meta": meta or None})
        return result

    async def _handle_list_prompts(self, ctx: ServerRequestContext, params: PaginatedRequestParams | None):
        await self.refresh_catalog()
        return ListPromptsResult(
            prompts=[prompt.model_copy(update={"name": n}) for n, (_, prompt) in self.prompt_routes.items()]
        )

    async def _handle_get_prompt(self, ctx: ServerRequestContext, params: GetPromptRequestParams) -> GetPromptResult:
        route = self.prompt_routes.get(params.name)
        if route is None:
            await self.refresh_catalog(force=True)
            route = self.prompt_routes.get(params.name)
        if route is None:
            raise ValueError(f"Unknown prompt: {params.name}")
        upstream, prompt = route
        log.info("prompt %s -> %s.%s", params.name, upstream.name, prompt.name)
        try:
            async with upstream.connect() as client:
                return await client.get_prompt(prompt.name, params.arguments)
        except Exception as exc:
            log.warning("prompt %s failed: %s", params.name, _reason(exc))
            raise ValueError(_user_message(upstream, exc)) from None


def _exposed(upstream: str, name: str, counts: Counter) -> str:
    return f"{upstream}_{name}" if counts[name] > 1 else name


async def _all_pages(list_fn, attr: str) -> list:
    items, cursor = [], None
    for _ in range(MAX_PAGES):
        page = await list_fn(cursor=cursor)
        items.extend(getattr(page, attr))
        cursor = page.next_cursor
        if not cursor:
            break
    return items


def _leaves(exc: BaseException) -> list[BaseException]:
    """The real errors inside the exception groups anyio wraps them in."""
    if isinstance(exc, BaseExceptionGroup):
        return [leaf for sub in exc.exceptions for leaf in _leaves(sub)]
    return [exc]


def _reason(exc: BaseException) -> str:
    return "; ".join(f"{type(e).__name__}: {e}" for e in _leaves(exc))


def _user_message(upstream: Upstream, exc: BaseException) -> str:
    for leaf in _leaves(exc):
        if isinstance(leaf, NeedsLogin):
            return str(leaf)
    # The upstream's tool errors come back as is_error results, not exceptions: this is transport trouble.
    return f"The {upstream.name} server could not be reached ({_reason(exc)[:200]}). Try again later."


def _error(text: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)
