"""
Thin wrapper around the Splunk MCP Server tools.

Exposes only the six tools that Splunk MCP Server 1.2.0 actually serves:

    splunk_get_info          — server health / version info
    splunk_get_indexes       — list all Splunk indexes
    splunk_get_metadata      — hosts / sources / sourcetypes for an index
    splunk_get_user_list     — list Splunk users
    splunk_run_query         — execute a SPL search
    splunk_run_saved_search  — run a named saved search

SPL generation is handled locally by analysis.spl_templates — no SAIA tools
or Anthropic API key are required at any point in the pipeline.
"""
from __future__ import annotations

import json
import os
from typing import Any


def _require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        raise RuntimeError(
            f"Environment variable {name!r} is required for live mode but is not set. "
            f"Copy .env.example to .env and fill in the values."
        )
    return val


class SplunkMCPClient:
    """
    Clean Python API over the six available Splunk MCP Server tools.

    Method  →  MCP tool name
    ──────────────────────────────────────────
    get_info()               → splunk_get_info
    get_indexes()            → splunk_get_indexes
    get_metadata(type, idx)  → splunk_get_metadata
    get_user_list()          → splunk_get_user_list
    run_query(spl, ...)      → splunk_run_query
    run_saved_search(name)   → splunk_run_saved_search

    In production pass use_mcp=True and supply the mcp_call_fn that wraps
    the actual MCP tool invocation.  In tests use MockSplunkMCPClient.
    """

    _TOOL_NAMES: dict[str, str] = {
        "get_info":          "splunk_get_info",
        "get_indexes":       "splunk_get_indexes",
        "get_metadata":      "splunk_get_metadata",
        "get_user_list":     "splunk_get_user_list",
        "run_query":         "splunk_run_query",
        "run_saved_search":  "splunk_run_saved_search",
    }

    def __init__(
        self,
        mcp_call_fn=None,   # callable(tool_name: str, **kwargs) -> dict
        use_mcp: bool = True,
    ):
        self._call = mcp_call_fn
        self._use_mcp = use_mcp

    @classmethod
    def from_env(cls) -> "SplunkMCPClient":
        """
        Build a live SplunkMCPClient from environment variables.

        Required env vars:
            SPLUNK_MCP_URL    e.g. https://localhost:8089/services/mcp
            SPLUNK_MCP_TOKEN  Splunk Bearer token (Settings → Tokens in Splunk Web)
        """
        from tools.mcp_client import create_mcp_bridge

        url   = os.environ.get("SPLUNK_MCP_URL", "https://localhost:8089/services/mcp")
        token = _require_env("SPLUNK_MCP_TOKEN")

        bridge = create_mcp_bridge(base_url=url, token=token)
        return cls(mcp_call_fn=bridge, use_mcp=True)

    # ------------------------------------------------------------------
    # Tool wrappers
    # ------------------------------------------------------------------

    def get_info(self) -> dict[str, Any]:
        return self._invoke("get_info")

    def get_indexes(self) -> list[str]:
        """
        Return a list of index name strings.

        The server returns rows like {"title": "soc_swarm", "totalEventCount": "200", ...}
        from the underlying ``| rest /services/data/indexes`` SPL, so we extract
        the "title" field.  Falls back gracefully to other shapes.
        """
        result = self._invoke("get_indexes")
        rows = result.get("results", result if isinstance(result, list) else [])
        if rows and isinstance(rows[0], dict):
            return [r.get("title") or r.get("name") or "" for r in rows if isinstance(r, dict)]
        return [str(r) for r in rows]

    def get_metadata(
        self,
        metadata_type: str = "sourcetypes",
        index: str = "*",
    ) -> dict[str, Any]:
        """
        Retrieve metadata about hosts, sources, or sourcetypes.

        Args:
            metadata_type: One of "hosts", "sources", "sourcetypes".
            index:         Index name or wildcard pattern (default "*").
        """
        return self._invoke("get_metadata", type=metadata_type, index=index)

    def get_user_list(self) -> list[str]:
        """
        Return a list of Splunk usernames.

        The server renames ``title`` → ``username`` in the SPL, so we look
        for that field.
        """
        result = self._invoke("get_user_list")
        rows = result.get("results", result if isinstance(result, list) else [])
        if rows and isinstance(rows[0], dict):
            return [
                r.get("username") or r.get("title") or r.get("name") or ""
                for r in rows if isinstance(r, dict)
            ]
        return [str(r) for r in rows]

    def run_query(
        self,
        spl: str,
        earliest: str = "-24h",
        latest: str = "now",
        max_results: int = 100,
    ) -> dict[str, Any]:
        """
        Execute a SPL search and return the raw result dict.

        The MCP server's ``splunk_run_query`` tool accepts the parameter as
        ``row_limit`` (not ``max_results``).
        """
        return self._invoke(
            "run_query",
            query=spl,
            earliest_time=earliest,
            latest_time=latest,
            row_limit=max_results,
        )

    def run_saved_search(self, saved_search_name: str) -> dict[str, Any]:
        return self._invoke("run_saved_search", saved_search_name=saved_search_name)

    # ------------------------------------------------------------------
    # Internal dispatcher
    # ------------------------------------------------------------------

    def _invoke(self, tool_name: str, **kwargs) -> dict[str, Any]:
        if not self._use_mcp or self._call is None:
            raise RuntimeError(
                "No MCP call function registered. "
                "Pass mcp_call_fn= when constructing SplunkMCPClient, "
                "or use MockSplunkMCPClient for tests."
            )
        mcp_name = self._TOOL_NAMES.get(tool_name, tool_name)
        raw = self._call(mcp_name, **kwargs)
        if isinstance(raw, str):
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return {"raw": raw}
        return raw or {}


class MockSplunkMCPClient(SplunkMCPClient):
    """Drop-in replacement for unit tests — returns canned responses without hitting Splunk."""

    def __init__(self):
        super().__init__(use_mcp=False)

    def run_query(self, spl: str, **_) -> dict[str, Any]:
        return {
            "results": [
                {"_time": "2026-06-09T10:00:00", "user": "jsmith",
                 "src_ip": "10.0.0.1", "failure_count": "12"},
                {"_time": "2026-06-09T10:05:00", "user": "jsmith",
                 "src_ip": "185.220.101.5", "failure_count": "1"},
            ],
            "result_count": 2,
            "query": spl,
        }

    def get_indexes(self) -> list[str]:
        return ["soc_swarm", "main", "windows", "linux_secure", "network"]

    def get_user_list(self) -> list[str]:
        return ["admin", "jsmith", "svc_account", "mwilliams"]

    def get_info(self) -> dict[str, Any]:
        return {"version": "9.2.0", "serverName": "splunk-demo", "licenseState": "OK"}
