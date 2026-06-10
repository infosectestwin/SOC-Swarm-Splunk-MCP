"""
EndpointAgent — investigates host / endpoint activity.

Checks performed:
  1. powershell_execution         — any PowerShell process creation
  2. powershell_encoded_command   — obfuscated/encoded PowerShell commands
  3. local_admin_creation         — local administrator account or group changes
  4. scheduled_task_creation      — new scheduled tasks, especially in suspicious paths
  5. outbound_connection          — unusual or high-volume outbound network connections

SPL queries are generated locally from fixed templates in analysis.spl_templates.
No MCP AI tools, Anthropic API, or external service of any kind is required.
"""
from __future__ import annotations

from typing import Any

from agents.base_agent import BaseAgent
from analysis import build_spl
from config import settings
from models import AgentReport


class EndpointAgent(BaseAgent):
    name = "EndpointAgent"
    entity_type = "host"

    def investigate(self, entity: str, context: dict[str, Any] | None = None) -> AgentReport:
        self._findings.clear()

        self._check_powershell_execution(entity)
        self._check_powershell_encoded_command(entity)
        self._check_local_admin_creation(entity)
        self._check_scheduled_task_creation(entity)
        self._check_outbound_connection(entity)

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

    def _check_powershell_execution(self, host: str) -> None:
        spl = build_spl("powershell_execution", host, index=settings.default_index)
        results = self.run_query(spl)
        a = self.analyze("powershell_execution", results)
        self.add_finding(a["severity"], a["title"], a["description"], spl, results)

    def _check_powershell_encoded_command(self, host: str) -> None:
        spl = build_spl("powershell_encoded_command", host, index=settings.default_index)
        results = self.run_query(spl)
        a = self.analyze("powershell_encoded_command", results)
        self.add_finding(a["severity"], a["title"], a["description"], spl, results)

    def _check_local_admin_creation(self, host: str) -> None:
        spl = build_spl("local_admin_creation", host, index=settings.default_index)
        results = self.run_query(spl)
        a = self.analyze("local_admin_creation", results)
        self.add_finding(a["severity"], a["title"], a["description"], spl, results)

    def _check_scheduled_task_creation(self, host: str) -> None:
        spl = build_spl("scheduled_task_creation", host, index=settings.default_index)
        results = self.run_query(spl)
        a = self.analyze("scheduled_task_creation", results)
        self.add_finding(a["severity"], a["title"], a["description"], spl, results)

    def _check_outbound_connection(self, host: str) -> None:
        spl = build_spl("outbound_connection", host, index=settings.default_index)
        results = self.run_query(spl)
        a = self.analyze("outbound_connection", results)
        self.add_finding(a["severity"], a["title"], a["description"], spl, results)
