"""
IdentityAgent — investigates authentication and user behaviour.

Checks performed:
  1. failed_login      — brute force / password spray detection
  2. successful_login  — login from new or unusual IP addresses
  3. mfa_failure       — MFA fatigue / bypass attempts

SPL queries are generated locally from fixed templates in analysis.spl_templates.
No MCP AI tools, Anthropic API, or external service of any kind is required.
"""
from __future__ import annotations

from typing import Any

from agents.base_agent import BaseAgent
from analysis import build_spl
from config import settings
from models import AgentReport


class IdentityAgent(BaseAgent):
    name = "IdentityAgent"
    entity_type = "user"

    def investigate(self, entity: str, context: dict[str, Any] | None = None) -> AgentReport:
        self._findings.clear()

        self._check_failed_login(entity)
        self._check_successful_login(entity)
        self._check_mfa_failure(entity)

        return AgentReport(
            agent_name=self.name,
            entity=entity,
            entity_type=self.entity_type,
            findings=list(self._findings),
            summary=self._build_summary(entity),
            risk_score=self._calculate_risk_score(self._findings),
        )

    # ------------------------------------------------------------------
    # Checks
    # ------------------------------------------------------------------

    def _check_failed_login(self, user: str) -> None:
        spl = build_spl("failed_login", user, index=settings.default_index)
        results = self.run_query(spl)
        a = self.analyze("failed_login", results)
        self.add_finding(a["severity"], a["title"], a["description"], spl, results)

    def _check_successful_login(self, user: str) -> None:
        spl = build_spl("successful_login", user, index=settings.default_index)
        results = self.run_query(spl)
        a = self.analyze("successful_login", results)
        self.add_finding(a["severity"], a["title"], a["description"], spl, results)

    def _check_mfa_failure(self, user: str) -> None:
        spl = build_spl("mfa_failure", user, index=settings.default_index)
        results = self.run_query(spl)
        a = self.analyze("mfa_failure", results)
        self.add_finding(a["severity"], a["title"], a["description"], spl, results)
