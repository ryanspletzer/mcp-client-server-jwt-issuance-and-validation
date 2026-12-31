"""
End-to-end integration tests for the mcp-client demo.

These tests exercise the *real* OAuth2 authorization code flow against a
live identity provider process (launched via `uv run`), then use the
resulting access token against the mcp-server over both transports,
exactly as the demo's `main()` does.

They are marked `e2e` and excluded from the default `uv run pytest`
invocation (see `addopts` in pyproject.toml). Run them explicitly with:

    uv run pytest -m e2e

They require ports 8000 (identity provider) and 8001 (MCP server over HTTP)
to be free, and are skipped automatically if something else is already
listening there.
"""

import asyncio
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main

IDENTITY_PROVIDER_DIR = str(Path(__file__).resolve().parent.parent.parent / "identity-provider")
MCP_SERVER_DIR = str(Path(__file__).resolve().parent.parent.parent / "mcp-server")
IDENTITY_PROVIDER_URL = "http://localhost:8000/"
STARTUP_TIMEOUT_SECONDS = 60

pytestmark = pytest.mark.e2e


def _port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("localhost", port)) == 0


@contextmanager
def _running_server(
    name: str, directory: str, port: int, url: str, *args: str
) -> Iterator[subprocess.Popen[bytes]]:
    """Run a component's main.py until the block exits.

    Skips the tests that need it if the port is already occupied by
    something else, rather than trying (and likely failing) to bind it.
    """
    if _port_in_use(port):
        pytest.skip(f"port {port} in use")

    # "uv" is intentionally resolved via PATH (same pattern main.py itself uses
    # to spawn mcp-server via StdioServerParameters); argv is fixed, no shell,
    # no untrusted input.
    process = subprocess.Popen(  # noqa: S603
        ["uv", "run", "--directory", directory, "python", "main.py", *args],  # noqa: S607
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
        last_error: Exception | None = None
        while time.monotonic() < deadline:
            if process.poll() is not None:
                output = process.stdout.read().decode(errors="replace") if process.stdout else ""
                raise RuntimeError(
                    f"{name} process exited early (code {process.returncode}):\n{output}"
                )
            try:
                # Any HTTP response will do, including the MCP server's 401.
                httpx.get(url, timeout=1.0)
            except httpx.HTTPError as exc:
                last_error = exc
                time.sleep(0.25)
            else:
                break
        else:
            raise RuntimeError(
                f"{name} did not respond within {STARTUP_TIMEOUT_SECONDS}s"
            ) from last_error

        yield process
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


@pytest.fixture(scope="session")
def identity_provider() -> Iterator[subprocess.Popen[bytes]]:
    """A real identity provider process, for the duration of the session."""
    with _running_server(
        "identity provider", IDENTITY_PROVIDER_DIR, 8000, IDENTITY_PROVIDER_URL
    ) as process:
        yield process


@pytest.fixture(scope="session")
def mcp_http_server(
    identity_provider: subprocess.Popen[bytes],
) -> Iterator[subprocess.Popen[bytes]]:
    """A real MCP server on the HTTP transport, for the duration of the session."""
    with _running_server(
        "MCP server", MCP_SERVER_DIR, 8001, main.MCP_RESOURCE, "--transport", "http"
    ) as process:
        yield process


def _assert_looks_like_jwt(token: str) -> None:
    assert isinstance(token, str)
    assert len(token.split(".")) == 3


def test_confidential_client_flow_end_to_end(identity_provider: subprocess.Popen[bytes]) -> None:
    access_token = asyncio.run(main.acquire_token(use_pkce=False))
    _assert_looks_like_jwt(access_token)

    # Prove the token is actually accepted by the MCP server, not just
    # well-formed.
    asyncio.run(main.connect_to_mcp_server_stdio(access_token))


def test_pkce_flow_end_to_end(identity_provider: subprocess.Popen[bytes]) -> None:
    access_token = asyncio.run(main.acquire_token(use_pkce=True))
    _assert_looks_like_jwt(access_token)


@pytest.mark.parametrize("use_pkce", [False, True], ids=["confidential", "pkce"])
def test_http_transport_end_to_end(
    mcp_http_server: subprocess.Popen[bytes],
    use_pkce: bool,
    capsys: pytest.CaptureFixture[str],
) -> None:
    access_token = asyncio.run(main.acquire_token_http(use_pkce))
    _assert_looks_like_jwt(access_token)

    asyncio.run(main.connect_to_mcp_server_http(access_token))

    # The tools ran as the user the token was issued for.
    assert "demo-user" in capsys.readouterr().out
