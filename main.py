"""
Splunk SOC Swarm — CLI entry point.

Usage:
    python main.py --alert '{"user":"jsmith","host":"WS-42","description":"..."}'
    python main.py --demo
"""
from __future__ import annotations

import argparse
import json
import logging
import sys

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(name)-28s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Splunk SOC Swarm")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--alert", metavar="JSON", help="Alert payload as a JSON string")
    group.add_argument("--demo",  action="store_true", help="Run the built-in demo scenario")
    parser.add_argument("--live", action="store_true", help="Use live Splunk MCP (default: mock)")
    parser.add_argument("--output", choices=["markdown", "json"], default="markdown")
    args = parser.parse_args()

    if args.demo:
        from demo.scenario import run_demo
        run_demo(live=args.live)
        return

    try:
        alert = json.loads(args.alert)
    except json.JSONDecodeError as exc:
        print(f"ERROR: Invalid JSON alert payload — {exc}", file=sys.stderr)
        sys.exit(1)

    from tools.splunk_mcp import SplunkMCPClient, MockSplunkMCPClient
    from agents.incident_commander import IncidentCommanderAgent

    splunk = SplunkMCPClient.from_env() if args.live else MockSplunkMCPClient()
    commander = IncidentCommanderAgent(splunk)
    investigation, exec_report = commander.run_investigation(alert)

    if args.output == "json":
        output = {
            "incident_id": exec_report.incident_id,
            "severity": exec_report.severity,
            "risk_score": exec_report.risk_score,
            "executive_summary": exec_report.executive_summary,
            "key_findings": exec_report.key_findings,
            "recommendations": exec_report.recommendations,
            "agent_reports": [r.to_dict() for r in investigation.reports],
        }
        print(json.dumps(output, indent=2))
    else:
        print(exec_report.to_markdown())


if __name__ == "__main__":
    main()
