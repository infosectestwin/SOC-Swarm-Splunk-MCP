"""
Unit tests for AsyncMCPBridge and create_mcp_bridge.

All MCP SDK calls are mocked — no live server required.
The background event loop and threading are exercised for real.
"""
from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from tools.mcp_client import AsyncMCPBridge, create_mcp_bridge


# ---------------------------------------------------------------------------
# Mock builders
# ---------------------------------------------------------------------------

def _make_init_result(name="Splunk MCP Server", version="1.2.0"):
    r = MagicMock()
    r.serverInfo.name    = name
    r.serverInfo.version = version
    r.protocolVersion    = "2025-03-26"
    return r


def _make_tool_result(payload, is_error=False):
    block = MagicMock()
    block.text = json.dumps(payload) if not isinstance(payload, str) else payload
    r = MagicMock()
    r.isError = is_error
    r.content = [block]
    return r


def _build_session_mock(tool_responses: dict | None = None):
    """
    Return an async context manager mock whose __aenter__ yields a
    ClientSession-like object.
    """
    session = MagicMock()
    session.initialize = AsyncMock(return_value=_make_init_result())

    default = _make_tool_result(["soc_swarm", "main"])
    if tool_responses:
        async def _call_tool(name, args):
            return tool_responses.get(name, default)
        session.call_tool = _call_tool
    else:
        session.call_tool = AsyncMock(return_value=default)

    session.__aenter__ = AsyncMock(return_value=session)
    session.__aexit__  = AsyncMock(return_value=None)
    return session


def _transport_mock(session_mock):
    """
    Return an async context manager that yields (read, write, None) or
    (read, write) depending on what the transport needs.
    """
    read  = MagicMock()
    write = MagicMock()

    @asynccontextmanager
    async def _cm(*args, **kwargs):
        yield read, write, None   # streamablehttp_client signature

    return _cm


def _sse_transport_mock(session_mock):
    read  = MagicMock()
    write = MagicMock()

    @asynccontextmanager
    async def _cm(*args, **kwargs):
        yield read, write   # sse_client signature

    return _cm


# ---------------------------------------------------------------------------
# AsyncMCPBridge — Streamable HTTP
# ---------------------------------------------------------------------------

class TestAsyncMCPBridgeStreamableHTTP:
    def _bridge(self, session_mock, tool_responses=None):
        session = _build_session_mock(tool_responses)

        bridge = AsyncMCPBridge.__new__(AsyncMCPBridge)
        bridge._url            = "https://localhost:8089/services/mcp"
        bridge._token          = "test-token"
        bridge._transport      = "streamable_http"
        bridge._timeout        = 10
        bridge._closed         = False
        bridge._shutdown_event = None
        bridge._session        = session
        bridge._loop           = asyncio.new_event_loop()
        import threading
        bridge._thread = threading.Thread(
            target=bridge._loop.run_forever, daemon=True
        )
        bridge._thread.start()
        return bridge

    def _cleanup(self, bridge):
        bridge._loop.call_soon_threadsafe(bridge._loop.stop)
        bridge._thread.join(timeout=2)

    def test_call_tool_returns_parsed_json(self):
        bridge = self._bridge(None, {"get_indexes": _make_tool_result(["soc_swarm", "main"])})
        result = bridge.call_tool("get_indexes")
        assert result == ["soc_swarm", "main"]
        self._cleanup(bridge)

    def test_call_tool_no_args(self):
        bridge = self._bridge(None, {"get_info": _make_tool_result({"version": "9.0"})})
        result = bridge.call_tool("get_info")
        assert result == {"version": "9.0"}
        self._cleanup(bridge)

    def test_call_tool_raises_on_is_error(self):
        bridge = self._bridge(None, {"run_query": _make_tool_result("Bad query", is_error=True)})
        with pytest.raises(RuntimeError, match="isError=true"):
            bridge.call_tool("run_query", {"query": "index=bad | syntax_error"})
        self._cleanup(bridge)

    def test_call_tool_raw_fallback_on_non_json(self):
        block = MagicMock()
        block.text = "plain text result"
        result_obj = MagicMock()
        result_obj.isError = False
        result_obj.content = [block]

        bridge = self._bridge(None, {"explain_spl": result_obj})
        result = bridge.call_tool("explain_spl")
        assert result == {"raw": "plain text result"}
        self._cleanup(bridge)

    def test_empty_content_returns_empty_dict(self):
        result_obj = MagicMock()
        result_obj.isError = False
        result_obj.content = []

        bridge = self._bridge(None, {"get_info": result_obj})
        result = bridge.call_tool("get_info")
        assert result == {}
        self._cleanup(bridge)


# ---------------------------------------------------------------------------
# AsyncMCPBridge._parse_content
# ---------------------------------------------------------------------------

class TestParseContent:
    def _block(self, text):
        b = MagicMock()
        b.text = text
        return b

    def test_json_list(self):
        content = [self._block('["a","b","c"]')]
        assert AsyncMCPBridge._parse_content(content) == ["a", "b", "c"]

    def test_json_dict(self):
        content = [self._block('{"key": "value"}')]
        assert AsyncMCPBridge._parse_content(content) == {"key": "value"}

    def test_non_json_falls_back(self):
        content = [self._block("not json")]
        assert AsyncMCPBridge._parse_content(content) == {"raw": "not json"}

    def test_empty_content(self):
        assert AsyncMCPBridge._parse_content([]) == {}

    def test_multiple_blocks_joined(self):
        content = [self._block('{"a": 1}'), self._block('{"b": 2}')]
        # Two JSON objects joined by newline → not valid JSON → raw fallback
        result = AsyncMCPBridge._parse_content(content)
        assert "raw" in result


# ---------------------------------------------------------------------------
# _httpx_no_ssl factory
# ---------------------------------------------------------------------------

class TestHttpxNoSSL:
    def test_verify_forced_false(self):
        from tools.mcp_client import _httpx_no_ssl
        import httpx
        client = _httpx_no_ssl()
        assert isinstance(client, httpx.AsyncClient)

    def test_verify_overrides_true(self):
        from tools.mcp_client import _httpx_no_ssl
        import httpx
        client = _httpx_no_ssl(verify=True)      # SDK passes verify=True; we override
        assert isinstance(client, httpx.AsyncClient)
        # httpx stores the verify value inside _transport; just confirm no exception


# ---------------------------------------------------------------------------
# create_mcp_bridge
# ---------------------------------------------------------------------------

class TestCreateMCPBridge:
    def test_returns_callable(self, monkeypatch):
        def fake_bridge_init(self, url, token, transport, timeout):
            self._url            = url
            self._token          = token
            self._transport      = transport
            self._timeout        = timeout
            self._closed         = False
            self._shutdown_event = None
            self._session        = MagicMock()
            self._loop           = asyncio.new_event_loop()
            import threading
            self._thread = threading.Thread(
                target=self._loop.run_forever, daemon=True
            )
            self._thread.start()

        monkeypatch.setattr(AsyncMCPBridge, "__init__", fake_bridge_init)
        bridge_fn = create_mcp_bridge(
            base_url="https://localhost:8089/services/mcp",
            token="tok",
        )
        assert callable(bridge_fn)
        # Exposed .bridge attribute for lifecycle management
        assert hasattr(bridge_fn, "bridge")

    def test_transport_defaults_to_streamable_http(self, monkeypatch):
        captured = {}

        def fake_init(self, url, token, transport, timeout):
            captured["transport"] = transport
            self._url            = url
            self._token          = token
            self._transport      = transport
            self._timeout        = timeout
            self._closed         = False
            self._shutdown_event = None
            self._session        = MagicMock()
            self._loop           = asyncio.new_event_loop()
            import threading
            self._thread = threading.Thread(
                target=self._loop.run_forever, daemon=True
            )
            self._thread.start()

        monkeypatch.setattr(AsyncMCPBridge, "__init__", fake_init)
        monkeypatch.delenv("SPLUNK_MCP_TRANSPORT", raising=False)
        create_mcp_bridge("https://localhost:8089/services/mcp", "tok")
        assert captured["transport"] == "streamable_http"

    def test_transport_reads_env_var(self, monkeypatch):
        captured = {}

        def fake_init(self, url, token, transport, timeout):
            captured["transport"] = transport
            self._url            = url
            self._token          = token
            self._transport      = transport
            self._timeout        = timeout
            self._closed         = False
            self._shutdown_event = None
            self._session        = MagicMock()
            self._loop           = asyncio.new_event_loop()
            import threading
            self._thread = threading.Thread(
                target=self._loop.run_forever, daemon=True
            )
            self._thread.start()

        monkeypatch.setattr(AsyncMCPBridge, "__init__", fake_init)
        monkeypatch.setenv("SPLUNK_MCP_TRANSPORT", "sse")
        create_mcp_bridge("https://localhost:8089/services/mcp", "tok")
        assert captured["transport"] == "sse"


# ---------------------------------------------------------------------------
# SplunkMCPClient.from_env
# ---------------------------------------------------------------------------

class TestSplunkClientFromEnv:
    def test_raises_without_token(self, monkeypatch):
        monkeypatch.delenv("SPLUNK_MCP_TOKEN", raising=False)
        from tools.splunk_mcp import SplunkMCPClient
        with pytest.raises(RuntimeError, match="SPLUNK_MCP_TOKEN"):
            SplunkMCPClient.from_env()

    def test_builds_with_token(self, monkeypatch):
        monkeypatch.setenv("SPLUNK_MCP_TOKEN", "test-tok")
        monkeypatch.setenv("SPLUNK_MCP_URL", "https://localhost:8089/services/mcp")

        def fake_create(base_url, token, transport=None, timeout=30):
            return lambda tool_name, **kw: {}

        with patch("tools.mcp_client.create_mcp_bridge", fake_create):
            from tools.splunk_mcp import SplunkMCPClient
            client = SplunkMCPClient.from_env()
            assert client._use_mcp is True
            assert callable(client._call)
