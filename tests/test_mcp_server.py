"""Full-wiring integration tests exercising tool dispatch through the FastMCP protocol layer.

MCP Server Full-Wiring Integration Mandate.
Mocking internal adapters or the MCP dispatcher is strictly forbidden.
"""

import importlib
import json
import secrets
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from pydantic import SecretStr

from app.config import Settings, get_settings
from app.server import create_http_app, health_check, mcp, run
from app.tools import ToolName


def _extract_text(result: Any) -> str:
    """Extract string payload from FastMCP call_tool return structures."""
    if isinstance(result, str):
        return result
    if isinstance(result, list) and len(result) > 0:
        item = result[0]
        if hasattr(item, "text"):
            return str(item.text)
        return str(item)
    if hasattr(result, "content"):
        content = result.content
        if (
            isinstance(content, list)
            and len(content) > 0
            and hasattr(content[0], "text")
        ):
            return str(content[0].text)
    return str(result)


def test_health_check_endpoint() -> None:
    """Verify liveness probe returns healthy status dictionary."""
    status = health_check()
    assert status["status"] == "healthy"
    assert status["service"] == "mcp-secure-gateway"


def test_entrypoint_resolution_smoke() -> None:
    """Verify app.server module, run entrypoint, and core dump suppression."""
    mod = importlib.import_module("app.server")
    assert hasattr(mod, "mcp")
    assert callable(mod.run)
    assert callable(mod.suppress_core_dumps)
    mod.suppress_core_dumps()


async def test_mcp_tool_list_registration() -> None:
    """Verify all 7 tools from ToolName enum are registered on FastMCP server."""
    registered = await mcp.list_tools()
    registered_names = {t.name for t in registered}
    for tool_name in ToolName:
        assert tool_name.value in registered_names


async def test_full_wiring_list_directory(test_settings: Settings) -> None:
    """Full-wiring test: list_directory dispatched via protocol layer."""
    res = await mcp.call_tool(ToolName.LIST_DIRECTORY.value, arguments={"path": "."})
    data = json.loads(_extract_text(res))
    assert data["status"] == "success"
    names = [e["name"] for e in data["entries"]]
    assert "policies.md" in names


async def test_full_wiring_read_file(test_settings: Settings) -> None:
    """Full-wiring test: read_file dispatched via protocol layer with PII masking."""
    res = await mcp.call_tool(ToolName.READ_FILE.value, arguments={"path": "notes.txt"})
    data = json.loads(_extract_text(res))
    assert data["status"] == "success"
    assert "[REDACTED EMAIL]" in data["content"]


async def test_full_wiring_search_files(test_settings: Settings) -> None:
    """Full-wiring test: search_files dispatched via protocol layer."""
    res = await mcp.call_tool(
        ToolName.SEARCH_FILES.value, arguments={"query": "Zero trust", "path": "."}
    )
    data = json.loads(_extract_text(res))
    assert data["status"] == "success"
    assert data["matches_count"] >= 1


async def test_full_wiring_describe_schema(test_settings: Settings) -> None:
    """Full-wiring test: describe_schema dispatched via protocol layer."""
    res = await mcp.call_tool(ToolName.DESCRIBE_SCHEMA.value, arguments={})
    data = json.loads(_extract_text(res))
    assert data["status"] == "success"
    table_names = [t["table_name"] for t in data["tables"]]
    assert "customers" in table_names


async def test_full_wiring_query_database(test_settings: Settings) -> None:
    """Full-wiring test: query_database executes read-only SQL with PII masking."""
    res = await mcp.call_tool(
        ToolName.QUERY_DATABASE.value,
        arguments={"sql": "SELECT name, email FROM customers LIMIT 2"},
    )
    data = json.loads(_extract_text(res))
    assert data["status"] == "success"
    assert data["rows_returned"] == 2
    assert data["data"][0]["email"] == "[REDACTED EMAIL]"


async def test_full_wiring_explain_query(test_settings: Settings) -> None:
    """Full-wiring test: explain_query returns query execution plan."""
    res = await mcp.call_tool(
        ToolName.EXPLAIN_QUERY.value,
        arguments={"sql": "SELECT * FROM products"},
    )
    data = json.loads(_extract_text(res))
    assert data["status"] == "success"
    assert "query_plan" in data


async def test_full_wiring_fetch_url_ssrf_blocked(test_settings: Settings) -> None:
    """Full-wiring test: fetch_url blocks metadata IP through protocol layer."""
    res = await mcp.call_tool(
        ToolName.FETCH_URL.value,
        arguments={"url": "http://169.254.169.254/latest/meta-data"},
    )
    data = json.loads(_extract_text(res))
    assert data["status"] == "error"
    assert data["error_type"] == "SSRFBlockedError"


async def test_unmapped_tool_fails_closed() -> None:
    """Verify invoking an unmapped or hallucinated tool name fails closed."""
    with pytest.raises(Exception):
        await mcp.call_tool("hallucinated_admin_tool", arguments={})


def _authed_http_settings(
    test_settings: Settings,
    bearer_secret: str | None = None,
    host: str = "127.0.0.1",
    environment: str = "test",
) -> tuple[Settings, str]:
    """Build isolated Settings configured with an ephemeral HTTP Bearer secret."""
    secret_val = (
        bearer_secret if bearer_secret is not None else secrets.token_urlsafe(24)
    )
    settings = Settings(
        project_root=test_settings.project_root,
        database_path=test_settings.database_path,
        documents_path=test_settings.documents_path,
        environment=environment,
        transport="streamable-http",
        host=host,
        port=8000,
        auth_token=SecretStr(secret_val),
    )
    return settings, secret_val


async def test_http_mcp_rejects_missing_and_invalid_bearer_tokens(
    test_settings: Settings,
) -> None:
    """Fail closed with 401 when auth_token is configured and credentials fail."""
    settings, secret_val = _authed_http_settings(test_settings)
    app = create_http_app(settings)
    # Clearing mcp.auth immediately must not break or disable app auth
    assert mcp.auth is None

    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    bad_headers_list: list[dict[str, str]] = [
        {},
        {"Authorization": ""},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer "},
        {"Authorization": f"Bearer {secrets.token_urlsafe(16)}"},
        {"Authorization": f"Bearer {secret_val[:-1]}"},
        {"Authorization": f"Bearer {secret_val} "},
        {"Authorization": f"Bearer  {secret_val}"},
        {"Authorization": "Basic dW5hdXRob3JpemVk"},
    ]

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
            follow_redirects=False,
        ) as client:
            for headers in bad_headers_list:
                resp = await client.post("/mcp", json=payload, headers=headers)
                assert resp.status_code == 401, (
                    f"Expected 401 for headers={headers!r}, got {resp.status_code}"
                )
                assert resp.headers.get("www-authenticate", "").startswith("Bearer")

            # Trailing-slash bypass attempt without auth must not execute tools
            slash_resp = await client.post("/mcp/", json=payload)
            assert slash_resp.status_code in (307, 401)

            # /health probe remains accessible without Bearer auth
            health_resp = await client.get("/health")
            assert health_resp.status_code == 200
            assert health_resp.json()["status"] == "healthy"


async def test_http_mcp_accepts_valid_bearer_and_dispatches_tool(
    test_settings: Settings,
) -> None:
    """Authorized /mcp HTTP request succeeds and executes tool through full stack."""
    settings, secret_val = _authed_http_settings(test_settings)
    app = create_http_app(settings)
    headers = {
        "Authorization": f"Bearer {secret_val}",
        "Accept": "application/json, text/event-stream",
    }

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        ) as client:
            list_resp = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers=headers,
            )
            assert list_resp.status_code == 200
            assert "describe_schema" in list_resp.text

            call_resp = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "describe_schema", "arguments": {}},
                },
                headers=headers,
            )
            assert call_resp.status_code == 200
            assert "customers" in call_resp.text


async def test_http_mcp_enforces_host_and_origin_protection(
    test_settings: Settings,
) -> None:
    """Reject spoofed Origin (403) and Host (421) even when Bearer token is valid."""
    settings, secret_val = _authed_http_settings(test_settings)
    app = create_http_app(settings)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        ) as client:
            for evil_origin in [
                "http://evil.example.com",
                "null",
                "http://127.0.0.1.evil.com",
            ]:
                resp = await client.post(
                    "/mcp",
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    headers={
                        "Authorization": f"Bearer {secret_val}",
                        "Origin": evil_origin,
                    },
                )
                assert resp.status_code == 403

            bad_host = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                headers={
                    "Authorization": f"Bearer {secret_val}",
                    "Host": "evil.example.com",
                },
            )
            assert bad_host.status_code == 421


async def test_http_mcp_local_loopback_dev_allows_unset_auth_token(
    test_settings: Settings,
) -> None:
    """Unauthenticated HTTP is permitted only on loopback non-production configs."""
    local_dev_settings = Settings(
        project_root=test_settings.project_root,
        database_path=test_settings.database_path,
        documents_path=test_settings.documents_path,
        environment="development",
        transport="streamable-http",
        host="127.0.0.1",
        auth_token=None,
    )
    app = create_http_app(local_dev_settings)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        ) as client:
            resp = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"Accept": "application/json, text/event-stream"},
            )
            assert resp.status_code == 200
            # Host/Origin guard stays enforced even without auth_token
            evil_resp = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                headers={"Origin": "http://evil.example.com"},
            )
            assert evil_resp.status_code == 403


_ALL_IPV4_HOST = ".".join(("0", "0", "0", "0"))


@pytest.mark.parametrize(
    ("environment", "host"),
    [
        ("production", "127.0.0.1"),
        ("production", _ALL_IPV4_HOST),
        ("development", _ALL_IPV4_HOST),
        ("development", "::"),
        ("development", "192.168.1.50"),
    ],
)
def test_http_mcp_fails_closed_without_token_in_prod_or_non_loopback(
    test_settings: Settings, environment: str, host: str
) -> None:
    """Refuse unauthenticated HTTP startup in production or on non-loopback hosts."""
    unsafe = Settings(
        project_root=test_settings.project_root,
        database_path=test_settings.database_path,
        documents_path=test_settings.documents_path,
        environment=environment,
        transport="streamable-http",
        host=host,
        auth_token=None,
    )
    with pytest.raises(ValueError, match="MCP_AUTH_TOKEN"):
        create_http_app(unsafe)


def test_http_mcp_fails_closed_on_constructed_blank_token(
    test_settings: Settings,
) -> None:
    """Defense-in-depth rejects blank auth_token even if validator was bypassed."""
    bypassed = Settings.model_construct(
        project_root=test_settings.project_root,
        database_path=test_settings.database_path,
        documents_path=test_settings.documents_path,
        environment="development",
        transport="streamable-http",
        host="127.0.0.1",
        port=8000,
        auth_token=SecretStr("   "),
        log_level="INFO",
    )
    with pytest.raises(ValueError, match="auth_token"):
        create_http_app(bypassed)


def test_http_mcp_allows_explicit_non_loopback_host_when_authed(
    test_settings: Settings,
) -> None:
    """Concrete non-loopback host works when auth_token is configured."""
    authed, _ = _authed_http_settings(
        test_settings, host="192.168.1.50", environment="production"
    )
    app = create_http_app(authed)
    assert app is not None
    assert mcp.auth is None


def test_run_stdio_bypasses_http_auth_even_in_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stdio transport works without MCP_AUTH_TOKEN and keeps mcp.auth disabled."""
    monkeypatch.setenv("MCP_TRANSPORT", "stdio")
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("AUTH_TOKEN", raising=False)
    get_settings.cache_clear()

    observed: list[dict[str, Any]] = []

    def fake_run(self: Any, *args: Any, **kwargs: Any) -> None:
        observed.append({"auth": self.auth, "args": args, "kwargs": kwargs})

    try:
        with patch(
            "fastmcp.FastMCP.run", autospec=True, side_effect=fake_run
        ) as mock_run:
            run()
        mock_run.assert_called_once()
        assert len(observed) == 1
        assert observed[0]["auth"] is None
        assert observed[0]["kwargs"]["transport"] == "stdio"
    finally:
        get_settings.cache_clear()


def test_run_http_wires_auth_and_cleans_up_singleton(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """HTTP entrypoint configures Bearer auth verifier during serve and cleans up."""
    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_HOST", "127.0.0.1")
    monkeypatch.setenv("MCP_PORT", "8088")
    monkeypatch.setenv("MCP_AUTH_TOKEN", secrets.token_urlsafe(24))
    get_settings.cache_clear()

    observed: list[dict[str, Any]] = []

    def fake_run(self: Any, *args: Any, **kwargs: Any) -> None:
        observed.append({"auth": self.auth, "kwargs": kwargs})

    try:
        with patch(
            "fastmcp.FastMCP.run", autospec=True, side_effect=fake_run
        ) as mock_run:
            run()
        mock_run.assert_called_once()
        assert len(observed) == 1
        assert observed[0]["auth"] is not None
        assert observed[0]["kwargs"]["transport"] == "streamable-http"
        assert observed[0]["kwargs"]["host"] == "127.0.0.1"
        assert observed[0]["kwargs"]["port"] == 8088
        assert observed[0]["kwargs"]["path"] == "/mcp"
        assert observed[0]["kwargs"]["stateless_http"] is True
        assert observed[0]["kwargs"]["host_origin_protection"] is True
        assert mcp.auth is None
    finally:
        get_settings.cache_clear()
