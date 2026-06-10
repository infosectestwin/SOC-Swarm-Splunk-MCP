# SOC Swarm

**Multi-agent security investigation platform powered by Splunk MCP Server**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![Splunk](https://img.shields.io/badge/Splunk-Enterprise-orange?logo=splunk&logoColor=white)
![MCP](https://img.shields.io/badge/MCP-Server%201.2.0-green)
![Tests](https://img.shields.io/badge/Tests-56%20passing-brightgreen)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

SOC Swarm is a multi-agent security investigation platform that connects to Splunk Enterprise via the Splunk MCP Server to coordinate specialised security agents. When an alert fires, the Incident Commander Agent triages it, dispatches specialist agents to investigate the identity and endpoint dimensions in sequence, and synthesises their findings into a structured, executive-ready incident report — all without requiring an external LLM, Anthropic API key, or cloud dependency.

A typical analyst spends 30–45 minutes pivoting through Splunk searches to close a single alert. SOC Swarm runs the same investigation in under 90 seconds against live data.

---

## Table of Contents

1. [Architecture](#architecture)
2. [Key Features](#key-features)
3. [MCP Integration](#mcp-integration)
4. [Agent Workflow](#agent-workflow)
5. [Dataset & SPL Templates](#dataset--spl-templates)
6. [Rule Engine](#rule-engine)
7. [Demo Scenario](#demo-scenario)
8. [Project Structure](#project-structure)
9. [Installation & Setup](#installation--setup)
10. [Running SOC Swarm](#running-soc-swarm)
11. [Screenshots](#screenshots)
12. [Future Enhancements](#future-enhancements)
13. [Hackathon Submission Notes](#hackathon-submission-notes)

---

## Architecture

![SOC Swarm Architecture](docs/SOC%20SWARM%20architecture.png)

---

## Key Features

- **Native Splunk MCP integration** — communicates with Splunk Enterprise through the official Splunk MCP Server 1.2.0 using the Model Context Protocol, not a REST API wrapper
- **Deterministic rule engine** — 8 local analysers score findings by severity with no external LLM; zero hallucination risk on SPL or findings
- **No external LLM required** — the full investigation pipeline runs offline; no Anthropic, OpenAI, or cloud AI dependency of any kind
- **Auditable SPL queries** — every finding carries the exact SPL query that produced it; all queries are version-controlled fixed templates in `analysis/spl_templates.py`
- **Executive-ready reporting** — structured incident reports with risk score (0–100), severity tier, chronological timeline, and keyword-matched containment recommendations
- **Dual transport support** — Streamable HTTP (MCP spec 2025-03-26) and SSE transports; auto-detected at startup
- **Mock mode** — full investigation pipeline runs without any Splunk connection for CI, demos, and development
- **Refactored from LLM-assisted design** — originally prototyped with `saia_generate_spl` / `saia_explain_spl` from the Splunk AI Assistant; refactored to fixed SPL templates and a local rule engine so the platform works on any Splunk instance without the separately-licensed AI Assistant cloud app

---

## MCP Integration

SOC Swarm connects to Splunk via the **Splunk MCP Server 1.2.0** app installed on Splunk Enterprise. The `AsyncMCPBridge` maintains a single persistent `ClientSession` in a background daemon thread. A single `asyncio.Event`-based lifecycle pattern ensures the transport and session context managers are entered and exited in the same asyncio Task, satisfying the anyio cancel-scope invariant — so the connection shuts down cleanly on exit.

### Available MCP Tools

| MCP Tool | Used For |
|---|---|
| `splunk_run_query` | Execute SPL searches — primary investigation tool |
| `splunk_get_indexes` | Enumerate indexes at startup and in connectivity tests |
| `splunk_get_metadata` | Retrieve sourcetypes, hosts, sources for an index |
| `splunk_get_user_list` | List Splunk users for scope validation |
| `splunk_run_saved_search` | Execute pre-built correlation searches |
| `splunk_get_info` | Server health check and version verification |

> **Note:** The Splunk AI Assistant tools (`saia_generate_spl`, `saia_explain_spl`, `saia_optimize_spl`, etc.) require the separately-licensed `Splunk_AI_Assistant_Cloud` app. SOC Swarm does not use or require these tools. SPL is generated entirely by `analysis/spl_templates.py`.

### Transport Configuration

```bash
# Default — POST-based, MCP spec 2025-03-26
SPLUNK_MCP_TRANSPORT=streamable_http

# Alternative — long-lived GET stream + POST messages
SPLUNK_MCP_TRANSPORT=sse
```

Run `python test_mcp_connection.py` to auto-detect the correct transport for your environment.

---

## Agent Workflow

```
Security Alert (user · host · severity)
        │
        ▼
┌─────────────────────────────────┐
│    Incident Commander Agent     │
│  Heuristic triage · Dispatch    │
└──────────────┬──────────────────┘
               │
         (sequential)
       ┌───────┴────────┐
       ▼                ▼
┌─────────────┐  ┌──────────────────┐
│  Identity   │  │    Endpoint      │
│    Agent    │  │      Agent       │
│  3 checks   │  │    5 checks      │
└──────┬──────┘  └────────┬─────────┘
       │                  │
       └────────┬──────────┘
                │  SPL via splunk_run_query (MCP)
                ▼
     ┌──────────────────────┐
     │  Splunk MCP Server   │
     │  splunk_run_query    │
     └──────────┬───────────┘
                │
                ▼
     ┌──────────────────────┐
     │   Splunk Enterprise  │
     │    soc_swarm index   │
     └──────────┬───────────┘
                │  structured results
                ▼
     ┌──────────────────────┐
     │   Local Rule Engine  │  ← 8 deterministic analysers
     │   No external LLM    │     no API key required
     └──────────┬───────────┘
                │  AgentReports
                ▼
     ┌──────────────────────┐
     │ Executive Report     │
     │       Agent          │
     └──────────┬───────────┘
                │
                ▼
     Incident Report
     Risk Score · Severity · Timeline · Actions
```

### Identity Agent — 3 SPL Checks

| Check | SPL Filter | What the Rule Engine Detects | Severity Triggers |
|---|---|---|---|
| `failed_login` | `event_type=failed_login user="..."` aggregated by `source_ip` | Failure count and number of source IPs | `critical` count > 50 or IPs > 10; `high` count > 10; `medium` count > 3 |
| `successful_login` | `event_type=successful_login user="..."` with `source_ip` | External IPs not in RFC-1918 space | `critical` > 3 new external IPs; `high` any external IP |
| `mfa_failure` | `event_type=mfa_failure user="..."` aggregated by `source_ip` | MFA failure count | `critical` count > 20; `high` count > 5; `medium` count > 1 |

### Endpoint Agent — 5 SPL Checks

| Check | SPL Filter | What the Rule Engine Detects | Severity Triggers |
|---|---|---|---|
| `powershell_execution` | `event_type=powershell_execution` + `spath host` + `rex parent_process` | Suspicious parent processes (Office apps, script hosts) or high volume | `critical` if parent is `winword.exe`, `excel.exe`, `mshta.exe`, etc.; `high` if count > 20; `medium` otherwise |
| `powershell_encoded_command` | `event_type=powershell_encoded_command` + `spath host` + `rex CommandLine` | Presence of Base64 / `-EncodedCommand` | Always `critical` — obfuscation is never benign |
| `local_admin_creation` | `event_type=local_admin_creation` + `spath host` + `rex Group_Name` | Administrator group membership changes | Always `high` |
| `scheduled_task_creation` | `event_type=scheduled_task_creation` + `spath host` + `rex TaskName` | Task paths in `Temp`, `AppData`, `ProgramData` | `critical` if suspicious path; `high` otherwise |
| `outbound_connection` | `event_type=outbound_connection` + `spath host` + `rex dest_ip`, `dest_port` | External IPs on non-standard ports | `high` if external + unusual port; `medium` if external + standard port |

### Risk Scoring

```
critical finding  →  +40 points
high finding      →  +20 points
medium finding    →  +10 points
low finding       →   +5 points
max score         →  100 points

critical incident  ≥ 80
high incident      ≥ 60
medium incident    ≥ 40
```

---

## Dataset & SPL Templates

### Dataset Schema

The included dataset `dataset/soc_swarm_events.ndjson` contains 200 synthetic security events dated 2024-06-15. Each event is a JSON object with this schema:

| Field | Type | Description |
|---|---|---|
| `timestamp` | ISO 8601 string | Event time |
| `user` | string | Username (e.g. `jsmith`) |
| `host` | string | Endpoint hostname (e.g. `WIN-001`) |
| `source_ip` | string | Originating IP address |
| `event_type` | string | One of the 8 types listed below |
| `severity` | string | Dataset label: `low` / `medium` / `high` / `critical` |
| `details` | string | Free-text with embedded `key=value` pairs |

**Event types in the dataset:**

```
failed_login            successful_login        mfa_failure
powershell_execution    powershell_encoded_command
local_admin_creation    scheduled_task_creation  outbound_connection
```

### SPL Query Pattern

All 8 SPL templates follow the same structure. Identity queries filter by `user`; endpoint queries filter by the JSON `host` field via `spath`:

```spl
-- Identity example (failed_login)
index=soc_swarm event_type=failed_login user="jsmith"
| stats count as failure_count by source_ip
| rename source_ip as src_ip
| sort -failure_count

-- Endpoint example (powershell_execution)
index=soc_swarm event_type=powershell_execution
| spath input=_raw path=host output=json_host
| where json_host="WIN-001"
| rex field=details "parent=(?<parent_process>\S+)"
| table _time, user, json_host, source_ip, severity, details, parent_process
| sort -_time
```

> **Why `spath` for the host field?**  When Splunk indexes events with `splunk add oneshot`, it sets the built-in `host` metadata field to the *indexing machine's* hostname, not the JSON payload value. A `host="WIN-001"` search therefore returns nothing. SOC Swarm uses `| spath input=_raw path=host output=json_host` to read the `host` value directly from the raw JSON, then filters with `| where json_host="WIN-001"`. All structured fields extracted by `rex` from the `details` string (e.g. `parent_process`, `CommandLine`, `Group_Name`, `TaskName`, `dest_ip`, `dest_port`) are named to match the field names the local rule engine expects.

---

## Rule Engine

`analysis/rule_engine.py` contains 8 deterministic analysers — one per check type. Each analyser receives the raw Splunk results dict and returns `{"severity": str, "title": str, "description": str}`.

No external LLM, Anthropic API key, Claude SDK, or network call is involved at any point in the analysis pipeline. All thresholds are static constants in the source code and are fully auditable.

**Refactoring note:** SOC Swarm was originally prototyped with calls to `saia_generate_spl` (dynamic SPL generation) and `saia_explain_spl` (LLM-narrated findings). Both tools require the `Splunk_AI_Assistant_Cloud` app, which is a separately-licensed cloud component not available in standard on-premises Splunk Enterprise deployments. The platform was refactored to use:

- Fixed SPL templates in `analysis/spl_templates.py` (replacing `saia_generate_spl`)
- Deterministic rule analysers in `analysis/rule_engine.py` (replacing `saia_explain_spl`)
- A template-based summary builder in `analysis/rule_engine.build_summary()` (replacing LLM narration)

The refactored design is faster, fully offline, and produces fully reproducible results.

---

## Demo Scenario

The built-in demo simulates a full **credential spray → account takeover → persistence → C2 → data exfiltration** chain against `jsmith` on endpoint `WIN-001`:

```
Attack Chain
────────────
1. Credential Spray        5 failed logins from external IP 91.108.4.1 (RU)
2. Account Takeover        Successful login from the same external IP
3. MFA Bypass              4 MFA failures (push-bomb pattern)
4. PowerShell Execution    6 PS sessions including credential harvesting (Mimikatz)
5. Obfuscated Payload      Base64-encoded TCPClient reverse shell to 185.220.101.34:4435
6. Persistence             svcbackup01 added to local Administrators group
7. Scheduled Task          Masquerading task \Microsoft\Windows\SvcHealth\CheckDiag
8. C2 / Exfiltration       5 outbound connections to 185.220.101.34; one transfer of ~889 MB
```

### Observed Live Demo Results

**IdentityAgent → jsmith** | Risk: 40/100

| Severity | Finding |
|---|---|
| MEDIUM | 5 failed logins from 91.108.4.1 |
| HIGH | Successful login from external IP 91.108.4.1 (geo: RU) |
| MEDIUM | 4 MFA failures from 91.108.4.1 |

**EndpointAgent → WIN-001** | Risk: 100/100 CRITICAL

| Severity | Finding |
|---|---|
| MEDIUM | 6 PowerShell execution events (file discovery, Mimikatz, port enum) |
| CRITICAL | 1 encoded PowerShell command — Base64 TCPClient shell to 185.220.101.34:4435 |
| HIGH | Local admin creation — `svcbackup01` added to Administrators via net.exe |
| HIGH | Scheduled task `\Microsoft\Windows\SvcHealth\CheckDiag` (masquerading system task) |
| HIGH | 5 outbound connections to 185.220.101.34 — includes 889 MB HTTPS upload |

**Final verdict: CRITICAL — Risk Score 100/100**

---

## Project Structure

```
soc-swarm/
│
├── main.py                          # CLI entry point (--demo | --alert JSON) [--live]
├── requirements.txt                 # mcp, httpx, python-dotenv, pytest
├── .env.example                     # Environment variable template
├── test_mcp_connection.py           # Standalone MCP connectivity verifier
│
├── agents/
│   ├── incident_commander.py        # Orchestrator — heuristic triage and dispatch
│   ├── identity_agent.py            # User investigation — 3 checks
│   ├── endpoint_agent.py            # Host investigation — 5 checks
│   ├── executive_report_agent.py    # Report synthesis — risk scoring
│   └── base_agent.py                # Shared scaffolding — run_query, formatted output
│
├── analysis/
│   ├── spl_templates.py             # 8 fixed SPL templates, build_spl(), EVENT_TYPES dict
│   └── rule_engine.py               # 8 deterministic severity analysers, build_summary()
│
├── tools/
│   ├── splunk_mcp.py                # SplunkMCPClient + MockSplunkMCPClient
│   └── mcp_client.py                # AsyncMCPBridge — persistent MCP session, atexit cleanup
│
├── models/
│   └── investigation.py             # Finding, AgentReport, Investigation, ExecutiveReport
│
├── config/
│   └── settings.py                  # Index, time range, risk threshold settings
│
├── demo/
│   ├── scenario.py                  # End-to-end demo runner (mock or live)
│   └── live_test.py                 # Live MCP bridge smoke test
│
├── dataset/
│   └── soc_swarm_events.ndjson      # 200 synthetic security events (2024-06-15)
│
├── docs/
│   ├── SOC SWARM architecture.png  # Architecture diagram
│   ├── Setup-1-MCPApp.png           # Splunk MCP Server app installation
│   ├── Setup-2-mcplist.png          # MCP tool list in Splunk Web
│   ├── Setup-3-mcptools.png         # MCP tool schemas
│   ├── Setup-4-availableTools.mp4   # Available tools walkthrough (video)
│   ├── Setup-5-dataset setup.png    # Dataset ingestion
│   ├── Live-1-MCP Connection.png    # Live MCP connection success
│   ├── Live-2-IdentityAgent Investigation.png
│   ├── Live-3-IdentityAgent Investigation.png
│   ├── Live-4-EndpointAgent Investigation.png
│   ├── Live-5-EndpointAgent Investigation.png
│   ├── Live-6-Executive Report.png
│   └── Live-7-Executive Report.png
│
└── tests/
    ├── test_agents.py               # 49 agent and rule engine tests
    └── test_mcp_client.py           # 7 MCP bridge tests
```

---

## Installation & Setup

### Prerequisites

- Python 3.10 or higher
- Splunk Enterprise with the **Splunk MCP Server** app installed and enabled
- A valid Splunk Bearer token (Splunk Web → Settings → Tokens)

### Install

```bash
git clone https://github.com/your-username/soc-swarm.git
cd soc-swarm
pip install -r requirements.txt
```

### Configure

```bash
cp .env.example .env
```

Edit `.env`:

```env
SPLUNK_MCP_URL=https://localhost:8089/services/mcp
SPLUNK_MCP_TOKEN=<your-splunk-bearer-token>
SPLUNK_MCP_TRANSPORT=streamable_http
SPLUNK_INDEX=soc_swarm
SPLUNK_EARLIEST=0
SPLUNK_LATEST=now
```

> `SPLUNK_EARLIEST=0` searches all indexed data, which is required for the 2024-06-15 demo dataset. Change to `-24h` or a specific date range for production alerts.

### Load the Dataset

Import `dataset/soc_swarm_events.ndjson` into a Splunk index named `soc_swarm`:

```bash
# Splunk CLI (run on the Splunk server)
splunk add oneshot dataset/soc_swarm_events.ndjson -index soc_swarm
```

Or upload via **Settings → Add Data → Upload** in Splunk Web, selecting `soc_swarm` as the target index.

> **Important:** `splunk add oneshot` indexes events with the Splunk server's hostname as the `host` metadata field, not the JSON `host` value. SOC Swarm handles this automatically via `spath` in all endpoint queries — no additional configuration is needed.

### Verify MCP Connectivity

```bash
python test_mcp_connection.py
```

This script connects to the MCP server, prints the full schema of every available tool, verifies all 6 required tools are present, and confirms the `soc_swarm` index is accessible. Expected connection output:

```
  ✓ Connected!
    Server  : Splunk_MCP_Server 1.2.0
    Protocol: 2025-06-18

  Required tool check
  ✓  splunk_get_info
  ✓  splunk_get_indexes
  ✓  splunk_get_metadata
  ✓  splunk_get_user_list
  ✓  splunk_run_query
  ✓  splunk_run_saved_search

  soc_swarm index: ✓ present
```

---

## Running SOC Swarm

### Mock Mode — no Splunk required

```bash
python main.py --demo
```

Runs the full investigation pipeline against canned responses. All 8 checks execute, the rule engine scores findings, and the executive report is printed. No environment variables needed.

### Live Mode — real Splunk data

```bash
python main.py --demo --live
```

Requires `.env` to be configured and `test_mcp_connection.py` to pass.

### Custom Alert — JSON payload

```bash
# Markdown output (default)
python main.py --alert '{"user":"jsmith","host":"WIN-001","severity":"high","description":"Suspicious login detected"}' --live

# JSON output — for integration with ticketing systems or SIEMs
python main.py --alert '{"user":"jsmith","host":"WIN-001","severity":"critical"}' --output json
```

The alert payload supports any field names for user and host:

```
user fields:  user, username, src_user, account, subject_user
host fields:  host, hostname, dest, src_host, computer, endpoint
```

### Run Tests

```bash
python -m pytest tests/ -v
```

```
56 passed in 0.20s
```

### Demo Scenario Runner (alternative entry point)

```bash
python demo/scenario.py          # mock
python demo/scenario.py --live   # live
```

---

## Screenshots

### Setup

**1 — Splunk MCP Server app installed in Splunk Enterprise**

![MCP App](docs/Setup-1-MCPApp.png)

**2 — MCP tool list in Splunk Web**

![MCP Tool List](docs/Setup-2-mcplist.png)

**3 — MCP tool schemas**

![MCP Tool Schemas](docs/Setup-3-mcptools.png)

**4 — Dataset ingested into the soc_swarm index**

![Dataset Setup](docs/Setup-5-dataset%20setup.png)

### Live Demo Run

**5 — MCP connection established**

![MCP Connection](docs/Live-1-MCP%20Connection.png)

**6 — IdentityAgent running SPL checks against jsmith**

![Identity Agent 1](docs/Live-2-IdentityAgent%20Investigation.png)

![Identity Agent 2](docs/Live-3-IdentityAgent%20Investigation.png)

**7 — EndpointAgent running SPL checks against WIN-001**

![Endpoint Agent 1](docs/Live-4-EndpointAgent%20Investigation.png)

![Endpoint Agent 2](docs/Live-5-EndpointAgent%20Investigation.png)

**8 — Executive report: CRITICAL 100/100**

![Executive Report 1](docs/Live-6-Executive%20Report.png)

![Executive Report 2](docs/Live-7-Executive%20Report.png)

---

## Future Enhancements

| Enhancement | Description |
|---|---|
| **Parallel agent dispatch** | Run Identity and Endpoint agents concurrently using `asyncio` or threads; architecture already supports it (agents share no state) |
| **Threat intelligence enrichment** | Cross-reference `source_ip` and `dest_ip` against VirusTotal, AbuseIPDB, or a local MISP instance |
| **Network Agent** | DNS exfiltration detection, beaconing pattern analysis, lateral movement correlation via network flow data |
| **MITRE ATT&CK mapping** | Map each finding to the corresponding technique ID (e.g. T1110 — Brute Force, T1059.001 — PowerShell) |
| **Analyst feedback loop** | Disposition labels from closed incidents feed back to tune rule engine thresholds |
| **Ticketing integration** | Auto-create Jira / ServiceNow tickets from the structured `ExecutiveReport` dataclass |
| **Streaming output** | Surface agent findings in real time as they complete, rather than batching at investigation close |

---

## Hackathon Submission Notes

**Event:** Splunk Agentic Ops Hackathon

**Tested against:** Splunk Enterprise 9.2.0 with Splunk MCP Server 1.2.0 on Windows 11.

**Dataset:** `dataset/soc_swarm_events.ndjson` — 200 synthetic security events covering the full kill-chain (credential spray through data exfiltration) designed to trigger all 8 detection types at meaningful severity levels.

### What Makes This Submission Different

| Design Choice | Why It Matters |
|---|---|
| Native MCP protocol | Uses `mcp>=1.1.0` SDK with a persistent `ClientSession` and a graceful event-based shutdown — not a REST wrapper. Works on any Splunk instance without the AI Assistant Cloud app. |
| Zero LLM dependency | The entire pipeline — SPL generation, result analysis, report synthesis — runs deterministically with no API key, no rate limits, no hallucination risk. |
| Auditable SPL | Every query is a named, version-controlled template in `analysis/spl_templates.py`. Judges and SOC teams can review exactly what was searched. |
| Structured output | `ExecutiveReport` is a typed Python dataclass with JSON export — ready to feed a SIEM, ticketing system, or dashboard without parsing free text. |
| Real-data verified | All 8 detection checks return live findings against the ingested dataset. Final risk score: CRITICAL 100/100. |
| 56 automated tests | Full coverage of agents, rule engine, SPL templates, and MCP bridge across mock and live execution modes. |
| Clean shutdown | `AsyncMCPBridge` uses an `asyncio.Event`-based lifecycle that satisfies anyio's cancel-scope requirement — no `RuntimeError` on exit. |
