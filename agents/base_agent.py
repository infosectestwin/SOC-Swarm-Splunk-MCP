"""
BaseAgent — shared scaffolding for all SOC Swarm agents.

Every agent:
  1. Calls build_spl() to get a fixed SPL template for the check type.
  2. Calls run_query() to execute it against Splunk via MCP.
  3. Calls analyze() to evaluate results with the local rule engine.
  4. Returns structured Finding objects.

No external LLM or API key is required at runtime.
"""
from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from typing import Any

from analysis import analyze, build_summary
from config import settings
from models import Finding, AgentReport
from tools import SplunkMCPClient

log = logging.getLogger(__name__)


class BaseAgent(ABC):
    name: str = "BaseAgent"
    entity_type: str = "unknown"   # "user" | "host"

    def __init__(self, splunk: SplunkMCPClient):
        self.splunk = splunk
        self._findings: list[Finding] = []

    # ------------------------------------------------------------------
    # Primitive operations
    # ------------------------------------------------------------------

    def run_query(
        self,
        spl: str,
        earliest: str | None = None,
        latest: str | None = None,
    ) -> dict[str, Any]:
        resolved_earliest = earliest or settings.default_earliest
        resolved_latest   = latest   or settings.default_latest

        _W = 60

        # Each pipeline stage on its own line for readability.
        parts = [p.strip() for p in spl.split("|")]
        spl_display = "\n".join(
            ["  " + parts[0]] + ["  | " + p for p in parts[1:]]
        )

        print()
        print("=" * _W)
        print(self.name)
        print("=" * len(self.name))
        print()
        print("RUNNING QUERY:")
        print(spl_display)
        print()

        results = self.splunk.run_query(spl, earliest=resolved_earliest, latest=resolved_latest)

        rows   = results.get("results", [])
        count  = results.get("result_count", len(rows))
        sample = rows[:3]

        print(f"RESULT COUNT: {count}")
        print()

        if sample:
            print(f"SAMPLE RESULTS ({len(sample)} of {count}):")
            for row in sample:
                for line in json.dumps(row, indent=2, default=str).splitlines():
                    print("  " + line)
                print()
        else:
            print("SAMPLE RESULTS:")
            print("  (no results)")
            print()

        print("=" * _W)

        return results

    def analyze(self, check_type: str, results: dict[str, Any]) -> dict[str, str]:
        """Evaluate Splunk results with the local rule engine."""
        return analyze(check_type, results)

    def add_finding(
        self,
        severity: str,
        title: str,
        description: str,
        spl_query: str,
        raw_results: dict[str, Any],
    ) -> Finding:
        f = Finding(
            agent=self.name,
            severity=severity,
            title=title,
            description=description,
            spl_query=spl_query,
            raw_results=raw_results,
        )
        self._findings.append(f)
        log.info("[%s] Finding (%s): %s", self.name, severity.upper(), title)
        return f

    # ------------------------------------------------------------------
    # Abstract interface
    # ------------------------------------------------------------------

    @abstractmethod
    def investigate(self, entity: str, context: dict[str, Any] | None = None) -> AgentReport:
        """
        Run all checks for a given entity (username or hostname).
        Returns an AgentReport with all findings and a risk score.
        """

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _build_summary(self, entity: str) -> str:
        return build_summary(entity, self.entity_type, self._findings)

    def _results_to_text(self, results: dict[str, Any], max_rows: int = 20) -> str:
        rows = results.get("results", [])
        if not rows:
            return "No results returned."
        return json.dumps(rows[:max_rows], indent=2, default=str)

    def _calculate_risk_score(self, findings: list[Finding]) -> int:
        """Weighted risk score: critical=40, high=20, medium=10, low=5."""
        weights = {"critical": 40, "high": 20, "medium": 10, "low": 5, "info": 0}
        total = sum(weights.get(f.severity, 0) for f in findings)
        return min(total, 100)
