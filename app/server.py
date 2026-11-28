"""FastMCP 4.x server entrypoint and protocol dispatcher.

Implements stateless streamable-http and stdio transports with full tool dispatch.
Bearer token auth is enforced fail-closed on ``/mcp`` HTTP requests when
``auth_token`` is configured (and required in production or non-loopback binds).
The stdio transport remains unauthenticated (trusted local subprocess).
"""

import hashlib
import hmac
import ipaddress
import os

import structlog
from fastmcp import FastMCP
from fastmcp.server.auth import AccessToken, TokenVerifier
from fastmcp.server.http import StarletteWithLifespan
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.config import Settings, get_settings
from app.logging import configure_logging, sanitize_log_value
from app.tools import (
    FilePathInput,
    SearchInput,
    SQLInput,
    ToolName,
    URLInput,
)
from app.tools import (
    describe_schema as _describe_schema,
)
from app.tools import (
    explain_query as _explain_query,
)
from app.tools import (
    fetch_url as _fetch_url,
)
from app.tools import (
    list_directory as _list_directory,
)
from app.tools import (
    query_database as _query_database,
)
from app.tools import (
    read_file as _read_file,
)
from app.tools import (
    search_files as _search_files,
)


class _BearerTokenVerifier(TokenVerifier):
    """Constant-time Bearer token verifier against a pre-shared secret.

    Stores only a keyed SHA-256 digest (never the raw secret attribute) and
    compares fixed-length digests via ``hmac.compare_digest`` to prevent
    timing and length side-channels. Returns ``None`` (-> 401) on mismatch.
    """

    def __init__(self, expected_token: str) -> None:
        super().__init__()
        self._hmac_key: bytes = os.urandom(32)
        self._expected_digest: bytes = hmac.new(
            self._hmac_key,
            expected_token.encode("utf-8"),
            hashlib.sha256,
        ).digest()

    async def verify_token(self, token: str) -> AccessToken | None:
        """Verify *token* against the configured secret (constant-time)."""
        candidate_digest = hmac.new(
            self._hmac_key,
            token.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        if hmac.compare_digest(candidate_digest, self._expected_digest):
            return AccessToken(token=token, client_id="bearer", scopes=[])
        return None


def _is_loopback_host(host: str) -> bool:
    """Return True only when *host* resolves to a local loopback interface."""
    normalized = host.strip().lower().strip("[]")
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _resolve_allowed_hosts(host: str) -> list[str] | None:
    """Return explicit allowed hosts when binding a concrete non-loopback address."""
    normalized = host.strip().lower().strip("[]")
    if not normalized or normalized == "localhost":
        return None
    try:
        addr = ipaddress.ip_address(normalized)
    except ValueError:
        return [host.strip()]
    if addr.is_loopback or addr.is_unspecified:
        return None
    return [normalized]


def _resolve_http_auth(settings: Settings) -> _BearerTokenVerifier | None:
    """Resolve HTTP Bearer auth verifier, failing closed on unsafe configurations.

    - Configured ``auth_token`` -> returns constant-time ``_BearerTokenVerifier``.
    - Missing ``auth_token`` in ``production`` or on non-loopback host -> raises
      ``ValueError`` (refuses unauthenticated network/production exposure).
    - Missing ``auth_token`` on local loopback in dev/test -> logs warning and
      returns ``None`` (Host/Origin protection remains active).
    """
    if settings.auth_token is not None:
        raw = settings.auth_token.get_secret_value()
        if not raw.strip() or any(ch in raw for ch in ("\r", "\n", "\0")):
            raise ValueError(
                "auth_token must be non-empty and free of control characters."
            )
        return _BearerTokenVerifier(raw)

    if settings.environment == "production" or not _is_loopback_host(settings.host):
        raise ValueError(
            "MCP_AUTH_TOKEN is required when running streamable-http transport in "
            f"environment={settings.environment!r} or on host={settings.host!r}."
        )

    structlog.get_logger("mcp.server").warning(
        "http_auth_disabled_local_loopback",
        host=sanitize_log_value(settings.host),
        environment=sanitize_log_value(settings.environment),
    )
    return None


mcp = FastMCP(
    name="mcp-secure-gateway",
    version="0.1.0",
)


@mcp.tool(name=ToolName.LIST_DIRECTORY)
def list_directory(path: str = ".") -> str:
    """List files and subdirectories within the sandboxed path."""
    return _list_directory(FilePathInput(path=path))


@mcp.tool(name=ToolName.READ_FILE)
def read_file(path: str) -> str:
    """Read contents of a sandboxed file with PII redaction and size limits."""
    return _read_file(FilePathInput(path=path))


@mcp.tool(name=ToolName.SEARCH_FILES)
def search_files(query: str, path: str = ".") -> str:
    """Search for a literal text pattern across sandboxed files (ReDoS-immune)."""
    return _search_files(SearchInput(query=query, path=path))


@mcp.tool(name=ToolName.DESCRIBE_SCHEMA)
def describe_schema() -> str:
    """Describe database tables and columns with sensitivity flags."""
    return _describe_schema()


@mcp.tool(name=ToolName.QUERY_DATABASE)
def query_database(sql: str) -> str:
    """Validate, clamp, and execute read-only SQL query with PII redaction."""
    return _query_database(SQLInput(sql=sql))


@mcp.tool(name=ToolName.EXPLAIN_QUERY)
def explain_query(sql: str) -> str:
    """Return EXPLAIN QUERY PLAN execution steps for a query."""
    return _explain_query(SQLInput(sql=sql))


@mcp.tool(name=ToolName.FETCH_URL)
def fetch_url(url: str) -> str:
    """Fetch content from a public web URL with SSRF protection."""
    return _fetch_url(URLInput(url=url))


def health_check() -> dict[str, str]:
    """Plain HTTP liveness probe endpoint"""
    return {"status": "healthy", "service": "mcp-secure-gateway"}


@mcp.custom_route("/health", methods=["GET"])
async def health_endpoint(request: Request) -> Response:
    """HTTP liveness probe route for health checking."""
    return JSONResponse(health_check())


def suppress_core_dumps() -> None:
    """Disable process core dumps to prevent secret leakage in crash dumps."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, AttributeError, OSError, ValueError):
        pass


def create_http_app(settings: Settings | None = None) -> StarletteWithLifespan:
    """Build the Starlette ASGI app for stateless Streamable HTTP transport.

    Enforces fail-closed Bearer auth when ``settings.auth_token`` is set (and
    rejects missing ``auth_token`` in production or non-loopback configs), while
    keeping strict Host/Origin DNS-rebinding protection enabled.
    """
    resolved = settings or get_settings()
    mcp.auth = _resolve_http_auth(resolved)
    try:
        return mcp.http_app(
            path="/mcp",
            transport="streamable-http",
            stateless_http=True,
            host_origin_protection=True,
            allowed_hosts=_resolve_allowed_hosts(resolved.host),
        )
    finally:
        # Clear singleton attribute immediately so callers/tests never inherit stale auth.
        mcp.auth = None


def run() -> None:
    """Server entrypoint executing stdio or streamable-http transport.

    When ``auth_token`` is configured (or required in production/non-loopback
    HTTP mode), Bearer auth is enforced fail-closed on ``/mcp``.  The stdio
    transport remains unauthenticated (trusted local subprocess pipe).
    """
    suppress_core_dumps()
    settings = get_settings()
    configure_logging(log_level=settings.log_level)

    if settings.transport == "streamable-http":
        mcp.auth = _resolve_http_auth(settings)
        try:
            mcp.run(
                transport="streamable-http",
                host=settings.host,
                port=settings.port,
                path="/mcp",
                stateless_http=True,
                host_origin_protection=True,
                allowed_hosts=_resolve_allowed_hosts(settings.host),
            )
        finally:
            mcp.auth = None
    else:
        mcp.auth = None
        mcp.run(transport="stdio")


if __name__ == "__main__":
    run()
