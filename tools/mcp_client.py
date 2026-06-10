"""
MCP client bridge — uses the official Python MCP SDK (mcp>=1.1.0).

Architecture
────────────
``AsyncMCPBridge`` runs a *persistent* MCP ``ClientSession`` inside a
dedicated background daemon thread running its own asyncio event loop.
Synchronous agent code submits coroutines via
``asyncio.run_coroutine_threadsafe()`` and blocks until the result is ready.

This approach gives us:
  • A single initialised session shared across all agent calls (no
    per-call connect + handshake overhead).
  • Clean async lifecycle — a single long-lived Task owns every async
    context manager so anyio cancel-scopes are always exited from the
    same Task that entered them.
  • Thread-safety — each ``call_tool`` submits one coroutine to the loop;
    the loop serialises them naturally.

Transport selection (``SPLUNK_MCP_TRANSPORT`` env var):
  streamable_http  (default) — POST-based, MCP spec 2025-03-26
  sse              — long-lived GET stream + POST messages, older spec

SSL
───
Splunk ships with a self-signed certificate on port 8089.  A custom
``httpx_client_factory`` is passed to both transports to force
``verify=False``; no global monkey-patching is required.

Usage::

    from tools.mcp_client import create_mcp_bridge

    mcp_call = create_mcp_bridge(
        base_url="https://localhost:8089/services/mcp",
        token="<splunk-bearer-token>",
    )
    indexes = mcp_call("splunk_get_indexes")
    spl     = 'index=soc_swarm event_type=failed_login | stats count as failure_count by source_ip | sort -failure_count'
    results = mcp_call("splunk_run_query", query=spl, earliest_time="0", latest_time="now")
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from typing import Any, Callable

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# httpx factory — disables SSL for Splunk's self-signed cert
# ---------------------------------------------------------------------------

def _httpx_no_ssl(**kwargs: Any):
    """
    httpx.AsyncClient factory passed to mcp transport constructors.
    Forces verify=False regardless of what kwargs the SDK supplies.
    """
    import httpx
    kwargs["verify"] = False
    return httpx.AsyncClient(**kwargs)


# ---------------------------------------------------------------------------
# AsyncMCPBridge
# ---------------------------------------------------------------------------

class AsyncMCPBridge:
    """
    Wraps an async MCP ``ClientSession`` in a synchronous interface.

    Lifecycle::

        bridge = AsyncMCPBridge(url, token)   # blocks ~1 s while connecting
        result = bridge.call_tool("get_indexes")
        bridge.close()                        # or rely on atexit registration
    """

    def __init__(
        self,
        url: str,
        token: str,
        transport: str = "streamable_http",
        timeout: int = 30,
    ) -> None:
        self._url       = url.rstrip("/")
        self._token     = token
        self._transport = transport
        self._timeout   = timeout
        self._closed    = False

        self._session: Any = None

        # _shutdown_event is an asyncio.Event created inside the loop thread
        # (asyncio objects must belong to the loop they are used with).
        # It is set by close() via call_soon_threadsafe to signal _run_session
        # to exit its context managers.
        self._shutdown_event: asyncio.Event | None = None

        # threading.Event lets __init__ block until the session is ready.
        self._ready_event    = threading.Event()
        self._startup_error: BaseException | None = None

        # Dedicated event loop in a background daemon thread.
        self._loop   = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever,
            daemon=True,
            name="mcp-event-loop",
        )
        self._thread.start()

        # Submit the single long-lived session coroutine.  Keeping the
        # concurrent.futures.Future lets close() wait for clean teardown.
        self._session_future = asyncio.run_coroutine_threadsafe(
            self._run_session(), self._loop
        )

        # Block until the session is ready (or startup fails / times out).
        if not self._ready_event.wait(timeout=self._timeout):
            self._closed = True
            self._stop_loop()
            raise RuntimeError(
                f"MCP session startup timed out after {self._timeout}s "
                f"({self._transport} → {self._url})"
            )
        if self._startup_error:
            self._closed = True
            self._stop_loop()
            raise RuntimeError(
                f"MCP session startup failed ({self._transport} → {self._url}): "
                f"{self._startup_error}"
            ) from self._startup_error

        log.info("[MCP] Bridge ready  transport=%s  url=%s", self._transport, self._url)

    # ── session lifecycle ────────────────────────────────────────────────────

    async def _run_session(self) -> None:
        """
        Single long-lived Task that owns the *entire* MCP session lifecycle.

        Both the transport and ClientSession context managers are entered AND
        exited inside this one Task.  That satisfies anyio's requirement that
        cancel scopes be exited from the same Task that entered them — which
        prevents the 'Attempted to exit cancel scope in a different task'
        RuntimeError on shutdown.
        """
        # asyncio.Event must be created inside the running loop.
        self._shutdown_event = asyncio.Event()
        headers = {"Authorization": f"Bearer {self._token}"}

        try:
            if self._transport == "streamable_http":
                from mcp.client.streamable_http import streamablehttp_client
                async with streamablehttp_client(
                    url=self._url,
                    headers=headers,
                    httpx_client_factory=_httpx_no_ssl,
                ) as (read, write, _):
                    await self._open_session(read, write)
                # streamablehttp_client.__aexit__ runs here — same Task ✓

            elif self._transport == "sse":
                from mcp.client.sse import sse_client
                async with sse_client(
                    url=self._url,
                    headers=headers,
                    httpx_client_factory=_httpx_no_ssl,
                ) as (read, write):
                    await self._open_session(read, write)
                # sse_client.__aexit__ runs here — same Task ✓

            else:
                raise ValueError(
                    f"Unknown MCP transport {self._transport!r}. "
                    "Use 'streamable_http' or 'sse'."
                )

        except Exception as exc:
            if not self._ready_event.is_set():
                self._startup_error = exc
                self._ready_event.set()
            elif not isinstance(exc, asyncio.CancelledError):
                log.debug("[MCP] Session ended with error: %s", exc)

    async def _open_session(self, read: Any, write: Any) -> None:
        """Initialise the ClientSession, signal ready, then wait for shutdown."""
        from mcp.client.session import ClientSession

        async with ClientSession(read, write) as session:
            self._session = session
            init = await session.initialize()
            log.info(
                "[MCP] Connected to %s %s  protocol=%s",
                init.serverInfo.name,
                init.serverInfo.version,
                init.protocolVersion,
            )
            self._ready_event.set()
            # Suspend here until close() fires the shutdown signal.
            await self._shutdown_event.wait()
        # ClientSession.__aexit__ runs here — same Task ✓

    # ── public sync API ──────────────────────────────────────────────────────

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        """
        Call an MCP tool synchronously.  Submits the coroutine to the
        background event loop and blocks until the result is available.
        """
        future = asyncio.run_coroutine_threadsafe(
            self._call_tool_async(name, arguments or {}),
            self._loop,
        )
        return future.result(timeout=self._timeout)

    def close(self) -> None:
        """
        Cleanly shut down the session and stop the background event loop.

        Idempotent — safe to call multiple times (e.g. explicit call +
        atexit registration).
        """
        if self._closed:
            return
        self._closed = True

        if self._shutdown_event is not None:
            # Wake up _run_session so its context managers exit in their own Task.
            self._loop.call_soon_threadsafe(self._shutdown_event.set)
            try:
                self._session_future.result(timeout=10)
            except Exception:
                pass

        self._stop_loop()

    # ── async internals ──────────────────────────────────────────────────────

    async def _call_tool_async(
        self, name: str, arguments: dict[str, Any]
    ) -> Any:
        result = await self._session.call_tool(name, arguments)

        if result.isError:
            msg = self._extract_text(result.content)
            raise RuntimeError(f"MCP tool '{name}' returned isError=true: {msg}")

        return self._parse_content(result.content)

    # ── content helpers ──────────────────────────────────────────────────────

    @staticmethod
    def _extract_text(content: Any) -> str:
        return "\n".join(
            block.text
            for block in content
            if hasattr(block, "text") and block.text
        )

    @classmethod
    def _parse_content(cls, content: Any) -> Any:
        """
        MCP tools return data as JSON encoded inside a TextContent block.
        Extract, JSON-parse, and return the native Python object.
        Falls back to ``{"raw": text}`` if parsing fails.
        """
        text = cls._extract_text(content)
        if not text:
            return {}
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"raw": text}

    # ── loop lifecycle ───────────────────────────────────────────────────────

    def _stop_loop(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)


# ---------------------------------------------------------------------------
# Public factory
# ---------------------------------------------------------------------------

def create_mcp_bridge(
    base_url: str,
    token: str,
    transport: str | None = None,
    timeout: int = 30,
) -> Callable[..., Any]:
    """
    Build and return a synchronous ``mcp_call(tool_name, **kwargs) -> Any``
    callable backed by a persistent MCP session.

    ``transport`` defaults to the ``SPLUNK_MCP_TRANSPORT`` env var, or
    ``"streamable_http"`` if that is unset.

    The bridge connects and initialises immediately (this call blocks
    until the MCP handshake is complete or raises on failure).

    An ``atexit`` handler is registered automatically so the bridge is
    always closed cleanly even if the caller never calls ``bridge.close()``.

    Example::

        mcp_call = create_mcp_bridge(
            base_url="https://localhost:8089/services/mcp",
            token="eyJ...",
        )
        indexes = mcp_call("splunk_get_indexes")
        spl     = 'index=soc_swarm event_type=failed_login | stats count as failure_count by source_ip | sort -failure_count'
        results = mcp_call("splunk_run_query", query=spl, earliest_time="0", latest_time="now")
    """
    import atexit

    resolved = transport or os.environ.get("SPLUNK_MCP_TRANSPORT", "streamable_http")

    bridge = AsyncMCPBridge(
        url=base_url,
        token=token,
        transport=resolved,
        timeout=timeout,
    )

    # Guarantee cleanup even when the caller never calls close() explicitly.
    atexit.register(bridge.close)

    def mcp_call(tool_name: str, **kwargs: Any) -> Any:
        log.debug("[bridge] %s %s", tool_name, kwargs or "")
        return bridge.call_tool(tool_name, kwargs if kwargs else None)

    # Expose bridge so callers can close explicitly if desired.
    mcp_call.bridge = bridge  # type: ignore[attr-defined]
    return mcp_call
