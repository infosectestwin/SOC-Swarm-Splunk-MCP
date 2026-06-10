"""
Connectivity test for the live Splunk MCP bridge.

Calls get_indexes, then run_query using a fixed SPL template, so you
can verify the MCP connection before running the full demo.

Usage:
    python demo/live_test.py

Required env vars (set in .env or shell):
    SPLUNK_MCP_URL=https://localhost:8089/services/mcp
    SPLUNK_MCP_TOKEN=<your-splunk-bearer-token>
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

# Load .env if present
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def _hr(title: str) -> None:
    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print("=" * 60)


def main() -> None:
    from tools.splunk_mcp import SplunkMCPClient

    print("\nSplunk SOC Swarm — Live MCP Connectivity Test")
    print(f"URL  : {os.environ.get('SPLUNK_MCP_URL', 'https://localhost:8089/services/mcp')}")
    print(f"Token: {'(set)' if os.environ.get('SPLUNK_MCP_TOKEN') else '(NOT SET — will fail)'}")

    try:
        client = SplunkMCPClient.from_env()
    except RuntimeError as exc:
        print(f"\nFATAL: {exc}")
        sys.exit(1)

    # ------------------------------------------------------------------
    # 1. get_indexes
    # ------------------------------------------------------------------
    _hr("1 · get_indexes")
    try:
        indexes = client.get_indexes()
        print(f"Returned {len(indexes)} index/indexes:")
        for idx in indexes:
            print(f"  • {idx}")
    except Exception as exc:
        print(f"FAILED: {exc}")
        sys.exit(1)

    # Pick a sensible index for the next call
    target_index = "soc_swarm" if "soc_swarm" in indexes else indexes[0] if indexes else "main"
    print(f"\nUsing index '{target_index}' for subsequent calls.")

    # ------------------------------------------------------------------
    # 2. run_query (fixed SPL template via build_spl)
    # ------------------------------------------------------------------
    _hr("2 · run_query")
    from analysis import build_spl
    spl = build_spl("failed_login", "jsmith", index=target_index)
    print(f"SPL (failed_login template for 'jsmith'):\n  {spl}\n")
    try:
        results = client.run_query(spl, earliest="-1h", max_results=10)
        row_count = len(results.get("results", []))
        print(f"Result count : {results.get('result_count', row_count)}")
        print(f"Rows returned: {row_count}")
        if row_count:
            print("\nFirst row:")
            print(json.dumps(results["results"][0], indent=2, default=str))
        else:
            print("(no results — index may be empty or search window too narrow)")
    except Exception as exc:
        print(f"FAILED: {exc}")
        sys.exit(1)

    print("\n" + "=" * 60)
    print("  All 2 calls succeeded. MCP bridge is working.")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
