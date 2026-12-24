"""Authorize the aggregator with an upstream, once: `mcp-aggregator-login <name>`, or `--status`.

Run it where the server runs (same DATA_DIR, same environment), e.g.
`docker compose exec mcp-aggregator mcp-aggregator-login menu`. It prints a link:
open it, type that upstream's password, and the upstream sends your browser back
to the running server's /oauth/callback, which stores the tokens.
"""

import argparse
import asyncio
import functools
import sys
import time

from . import config
from .upstream import LOGIN_TTL, Upstream, UpstreamError

# Flushed: the command may run with its output piped (docker exec without a tty, logs).
print = functools.partial(print, flush=True)


def _status(upstreams: list[Upstream]) -> None:
    for u in upstreams:
        tokens = u.tokens()
        if tokens:
            since = time.strftime("%Y-%m-%d %H:%M", time.localtime(tokens.get("authorized_at", 0)))
            print(f"{u.name:<16} authorized since {since}  {u.url}")
        else:
            print(f"{u.name:<16} not authorized          {u.url}")


async def _login(upstream: Upstream, public_url: str) -> int:
    before = (upstream.tokens() or {}).get("authorized_at")
    try:
        link = await upstream.start_login(public_url + config.CALLBACK_PATH)
    except (UpstreamError, OSError) as exc:
        print(f"{upstream.name}: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # httpx errors and unexpected answers: say what failed, not a traceback
        print(f"{upstream.name}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    if link is None:
        print(f"{upstream.name} answers without a token: nothing to authorize.")
        return 0
    print(f"Open this link within {LOGIN_TTL // 60} minutes and type the password of {upstream.name}:\n\n{link}\n")
    print("Waiting for the authorization (Ctrl+C to stop waiting; the link stays valid)...")
    deadline = time.time() + LOGIN_TTL
    while time.time() < deadline:
        await asyncio.sleep(2)
        authorized = (upstream.tokens() or {}).get("authorized_at")
        if authorized and authorized != before:
            print(f"{upstream.name} is authorized.")
            return 0
    print("The link expired; run the command again.", file=sys.stderr)
    return 1


def main() -> None:
    parser = argparse.ArgumentParser(prog="mcp-aggregator-login", description=__doc__.split("\n")[0])
    parser.add_argument("upstream", nargs="?", help="name of the upstream, as in UPSTREAMS")
    parser.add_argument("--status", action="store_true", help="show which upstreams are authorized")
    args = parser.parse_args()
    public_url, store, upstreams = config.load()
    by_name = {u.name: u for u in upstreams}
    if args.status or not args.upstream:
        _status(upstreams)
        return
    if args.upstream not in by_name:
        parser.error(f"unknown upstream {args.upstream!r}; UPSTREAMS has {', '.join(by_name)}")
    try:
        sys.exit(asyncio.run(_login(by_name[args.upstream], public_url)))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
