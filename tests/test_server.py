"""Remote server startup checks (run in a subprocess: importing server.py reads the configuration)."""

import os
import subprocess
import sys

BASE_ENV = {
    "PUBLIC_URL": "https://agg.example.com",
    "MCP_PASSWORD": "x" * 24,
    "UPSTREAMS": "a=http://127.0.0.1:9/mcp,b=http://127.0.0.1:9/other",
}


def _run(tmp_path, code, **env):
    full = {**os.environ, **BASE_ENV, "DATA_DIR": str(tmp_path), **env}
    full = {k: v for k, v in full.items() if v is not None}
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=full)


def test_starts(tmp_path):
    r = _run(tmp_path, "from mcp_aggregator import server; print(sorted(server.mcp.upstreams))")
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "['a', 'b']"


def test_refuses_public_listen_address(tmp_path):
    r = _run(tmp_path, "from mcp_aggregator import server", LISTEN_HOST="0.0.0.0")
    assert r.returncode != 0 and "not a loopback address" in r.stderr


def test_short_password_refused(tmp_path):
    r = _run(tmp_path, "from mcp_aggregator import server", MCP_PASSWORD="short")
    assert r.returncode != 0 and "at least 20 characters" in r.stderr


def test_upstreams_required(tmp_path):
    r = _run(tmp_path, "from mcp_aggregator import server", UPSTREAMS="")
    assert r.returncode != 0 and "UPSTREAMS is empty" in r.stderr


def test_mcp_needs_a_token_and_callback_needs_a_login(tmp_path):
    code = (
        "from starlette.testclient import TestClient; from mcp_aggregator import server; "
        "c = TestClient(server.mcp.streamable_http_app(host='127.0.0.1'), base_url='http://127.0.0.1:8769'); "
        "print(c.post('/mcp', json={}).status_code, c.get('/health').status_code, "
        "c.get('/oauth/callback?state=forged&code=x').status_code, "
        "c.get('/oauth/callback?error=access_denied').status_code)"
    )
    r = _run(tmp_path, code, PUBLIC_URL="http://127.0.0.1:8769")
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["401", "200", "400", "400"]
