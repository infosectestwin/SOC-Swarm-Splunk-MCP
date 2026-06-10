"""
Standalone connectivity test for the Splunk MCP Server.

Discovers the actual tool names at runtime, then calls splunk_get_info
and splunk_get_indexes and prints the returned payloads.  Also prints
the full input schema for every tool the server exposes.

Usage:
    python test_mcp_connection.py

Required env vars (copy .env.example → .env and fill in):
    SPLUNK_MCP_URL=https://localhost:8089/services/mcp
    SPLUNK_MCP_TOKEN=<your-splunk-bearer-token>

Optional:
    SPLUNK_MCP_TRANSPORT=streamable_http   (default) or sse
"""
from __future__ import annotations

import asyncio
import json
import os
import sys

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

MCP_URL   = os.environ.get("SPLUNK_MCP_URL",   "https://localhost:8089/services/mcp")
MCP_TOKEN = os.environ.get("SPLUNK_MCP_TOKEN", "")

# Tools this script explicitly calls after discovery.
CALL_TOOLS = ["splunk_get_info", "splunk_get_indexes"]

# Tools that must be present for the swarm to function.
# Note: splunk_generate_spl / saia_* tools require Splunk_AI_Assistant_Cloud
# (not installed) — the swarm uses local SPL templates instead.
REQUIRED_TOOLS = [
    "splunk_get_info",
    "splunk_get_indexes",
    "splunk_get_metadata",
    "splunk_get_user_list",
    "splunk_run_query",
    "splunk_run_saved_search",
]


# ── formatting helpers ───────────────────────────────────────────────────────

def _hr(title: str) -> None:
    print(f"\n{'─' * 64}")
    print(f"  {title}")
    print("─" * 64)


def _extract_text(content) -> str:
    return "\n".join(b.text for b in content if hasattr(b, "text") and b.text)


def _pretty_json(raw: str, max_chars: int = 2000) -> str:
    try:
        s = json.dumps(json.loads(raw), indent=2)
    except (json.JSONDecodeError, ValueError):
        s = raw
    return s[:max_chars] + (" …" if len(s) > max_chars else "")


def _httpx_no_ssl(**kwargs):
    import httpx
    kwargs["verify"] = False
    return httpx.AsyncClient(**kwargs)


# ── schema printer ───────────────────────────────────────────────────────────

def _print_tool_schemas(tools: list) -> None:
    """
    Print every tool name, description, and input-schema parameters.

    inputSchema is a JSON Schema object; we render its 'properties' dict
    in a compact table so the output is human-readable at a glance.
    """
    _hr(f"Tool schemas  ({len(tools)} tools)")

    for tool in sorted(tools, key=lambda t: t.name):
        print(f"\n  ┌─ {tool.name}")

        desc = (tool.description or "").strip().replace("\n", " ")
        if desc:
            print(f"  │  {desc[:72]}")

        schema = tool.inputSchema or {}
        props: dict = schema.get("properties", {})
        required: set = set(schema.get("required", []))

        if not props:
            print("  │  Parameters: (none)")
        else:
            print("  │  Parameters:")
            for pname, pdef in props.items():
                ptype = pdef.get("type", "any")
                req   = "required" if pname in required else "optional"
                pdesc = pdef.get("description", "")[:44].replace("\n", " ")
                print(f"  │    {pname:<22} {ptype:<10} {req:<10} {pdesc}")

        print("  └" + "─" * 52)


# ── core checks ──────────────────────────────────────────────────────────────

async def _run_checks(session) -> None:
    """
    1. list_tools  — discover what the server actually exposes
    2. Print full schema for every tool
    3. Verify required tools are present
    4. Call splunk_get_info and print payload
    5. Call splunk_get_indexes and print payload
    """

    # ── 1. list_tools ────────────────────────────────────────────────────────
    _hr("list_tools")
    tools_result = await session.list_tools()
    tools = tools_result.tools
    tool_names = {t.name for t in tools}

    print(f"  {len(tools)} tool(s) reported by server:\n")
    for t in sorted(tools, key=lambda x: x.name):
        desc = (t.description or "")[:55].replace("\n", " ")
        print(f"    {t.name:<36} {desc}")

    # ── 2. schema dump ───────────────────────────────────────────────────────
    _print_tool_schemas(tools)

    # ── 3. required-tool check ───────────────────────────────────────────────
    _hr("Required tool check")
    all_present = True
    for name in REQUIRED_TOOLS:
        present = name in tool_names
        mark    = "✓" if present else "✗ MISSING"
        print(f"  {mark}  {name}")
        if not present:
            all_present = False

    if not all_present:
        print("\n  WARNING: one or more required tools are missing.")
        print("  The swarm may not function correctly.")

    # ── 4 & 5. live tool calls ───────────────────────────────────────────────
    for tool_name in CALL_TOOLS:
        _hr(f"call_tool: {tool_name}")

        if tool_name not in tool_names:
            print(f"  SKIPPED — {tool_name!r} not advertised by server")
            continue

        result = await session.call_tool(tool_name, {})

        if result.isError:
            print(f"  ERROR: {_extract_text(result.content)}")
            continue

        raw = _extract_text(result.content)
        print(_pretty_json(raw))

        # Extra check for get_indexes: confirm soc_swarm is present
        if tool_name == "splunk_get_indexes":
            try:
                data    = json.loads(raw)
                indexes = data if isinstance(data, list) else data.get("indexes", [])
                # Server may return a list of strings or a list of dicts with a "name" field.
                if indexes and isinstance(indexes[0], dict):
                    index_names = {
                        idx.get("name") or idx.get("title") or idx.get("index", "")
                        for idx in indexes
                    }
                else:
                    index_names = set(indexes)
                tag = "✓ present" if "soc_swarm" in index_names else "✗ NOT FOUND"
                print(f"\n  soc_swarm index: {tag}")
            except (json.JSONDecodeError, AttributeError, IndexError):
                pass


# ── transport wrappers ───────────────────────────────────────────────────────

async def _try_streamable_http() -> bool:
    from mcp.client.streamable_http import streamablehttp_client
    from mcp.client.session import ClientSession

    print("\n[1/2] Streamable HTTP transport  (POST-based, spec 2025-03-26)")
    print(f"      URL: {MCP_URL}")

    try:
        async with streamablehttp_client(
            url=MCP_URL,
            headers={"Authorization": f"Bearer {MCP_TOKEN}"},
            httpx_client_factory=_httpx_no_ssl,
        ) as (read, write, _):
            async with ClientSession(read, write) as session:
                init = await session.initialize()
                print(f"\n  ✓ Connected!")
                print(f"    Server  : {init.serverInfo.name} {init.serverInfo.version}")
                print(f"    Protocol: {init.protocolVersion}")
                await _run_checks(session)
        return True
    except Exception as exc:
        print(f"\n  ✗ Failed: {type(exc).__name__}: {exc}")
        return False


async def _try_sse(url: str) -> bool:
    from mcp.client.sse import sse_client
    from mcp.client.session import ClientSession

    print(f"\n[2/2] SSE transport  (GET + POST, older MCP spec)")
    print(f"      URL: {url}")

    try:
        async with sse_client(
            url=url,
            headers={"Authorization": f"Bearer {MCP_TOKEN}"},
            httpx_client_factory=_httpx_no_ssl,
        ) as (read, write):
            async with ClientSession(read, write) as session:
                init = await session.initialize()
                print(f"\n  ✓ Connected!")
                print(f"    Server  : {init.serverInfo.name} {init.serverInfo.version}")
                print(f"    Protocol: {init.protocolVersion}")
                await _run_checks(session)
        return True
    except Exception as exc:
        print(f"\n  ✗ Failed: {type(exc).__name__}: {exc}")
        return False


# ── main ─────────────────────────────────────────────────────────────────────

async def main() -> None:
    print("=" * 64)
    print("  Splunk SOC Swarm — MCP Connectivity Test")
    print("=" * 64)

    if not MCP_TOKEN:
        print("\nFATAL: SPLUNK_MCP_TOKEN is not set.")
        print("  1. Copy .env.example to .env")
        print("  2. Generate a token: Splunk Web → Settings → Tokens")
        print("  3. Set SPLUNK_MCP_TOKEN=<token>")
        sys.exit(1)

    print(f"\n  MCP URL  : {MCP_URL}")
    print(f"  Token    : {MCP_TOKEN[:8]}… ({len(MCP_TOKEN)} chars)")

    forced = os.environ.get("SPLUNK_MCP_TRANSPORT", "").lower()

    success           = False
    winning_transport = None

    if forced == "sse":
        for url in [MCP_URL, MCP_URL.rstrip("/") + "/sse"]:
            if await _try_sse(url):
                success, winning_transport = True, "sse"
                break
    else:
        if await _try_streamable_http():
            success, winning_transport = True, "streamable_http"
        else:
            for url in [MCP_URL, MCP_URL.rstrip("/") + "/sse"]:
                if await _try_sse(url):
                    success, winning_transport = True, "sse"
                    if url != MCP_URL:
                        print(f"\n  Note: SSE connected on {url}")
                        print(f"        Set SPLUNK_MCP_URL={url} in .env to use this permanently.")
                    break

    print("\n" + "=" * 64)
    if success:
        print(f"  SUCCESS  transport={winning_transport}")
        print()
        print("  Add to your .env to lock in the working transport:")
        print(f"    SPLUNK_MCP_TRANSPORT={winning_transport}")
        print()
        print("  Then run the full demo:")
        print("    python demo/scenario.py --live")
    else:
        print("  FAILED — neither transport connected.")
        print()
        print("  Checklist:")
        print("    • Is the Splunk MCP Server app enabled?")
        print("    • Is SPLUNK_MCP_TOKEN a valid, non-expired token?")
        print("    • Is SPLUNK_MCP_URL reachable from this machine?")
        print("    • Try:  curl -k -X POST https://localhost:8089/services/mcp")
        sys.exit(1)
    print("=" * 64 + "\n")


if __name__ == "__main__":
    asyncio.run(main())
