"""
Hackathon demo scenario — runs end-to-end with mock or live Splunk.

Usage:
    python demo/scenario.py              # mock mode — no Splunk needed
    python demo/scenario.py --live       # live Splunk via MCP bridge

Live mode requires:
    SPLUNK_MCP_URL=https://localhost:8089/services/mcp
    SPLUNK_MCP_TOKEN=<your-splunk-bearer-token>

The demo simulates:
    "Multiple failed logins from external IP, followed by a successful
    login from the same IP, then anomalous PowerShell on the user's host."
"""
from __future__ import annotations

import argparse
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(name)-28s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
)

DEMO_ALERT = {
    "alert_name": "Brute-force + anomalous login + endpoint anomaly",
    "severity": "high",
    "description": (
        "User jsmith had 47 failed logins over 10 minutes from 185.220.101.5, "
        "followed by a successful login from the same IP. "
        "30 minutes later WORKSTATION-42 (jsmith's machine) exhibited "
        "unusual powershell activity."
    ),
    "user": "jsmith",
    "host": "WIN-001",
    "src_ip": "185.220.101.5",
    "timestamp": "2026-06-09T09:52:00Z",
}


def _build_client(live: bool):
    if live:
        from tools.splunk_mcp import SplunkMCPClient
        return SplunkMCPClient.from_env()
    else:
        from tools.splunk_mcp import MockSplunkMCPClient
        return MockSplunkMCPClient()


def run_demo(live: bool = False) -> None:
    from agents.incident_commander import IncidentCommanderAgent

    splunk = _build_client(live)

    print("\n" + "=" * 70)
    print("  SPLUNK SOC SWARM — Hackathon Demo")
    print(f"  Mode: {'LIVE (Splunk MCP)' if live else 'MOCK'}")
    print("=" * 70)
    print("\nIncoming Alert:")
    for k, v in DEMO_ALERT.items():
        print(f"  {k:<16} {v}")
    print()

    commander = IncidentCommanderAgent(splunk)
    investigation, exec_report = commander.run_investigation(DEMO_ALERT)

    print("\n" + "-" * 70)
    print("  AGENT REPORTS")
    print("-" * 70)
    for report in investigation.reports:
        print(f"\n[{report.agent_name}] Entity: {report.entity} | Risk: {report.risk_score}/100")
        print(f"  Summary: {report.summary}")
        for f in report.findings:
            print(f"  [{f.severity.upper():8}] {f.title}")

    print("\n" + "=" * 70)
    print("  EXECUTIVE REPORT")
    print("=" * 70)
    print(exec_report.to_markdown())
    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Splunk SOC Swarm demo")
    parser.add_argument("--live", action="store_true", help="Use live Splunk MCP")
    args = parser.parse_args()
    run_demo(live=args.live)
