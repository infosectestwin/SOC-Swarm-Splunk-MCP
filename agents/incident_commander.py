"""
IncidentCommanderAgent — orchestrates the full investigation workflow.

Triage is purely heuristic — common alert field names are inspected directly.
No external LLM is required at any point in the pipeline.

Pipeline:
  alert -> heuristic triage -> dispatch agents -> executive report
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Any

from agents.identity_agent import IdentityAgent
from agents.endpoint_agent import EndpointAgent
from agents.executive_report_agent import ExecutiveReportAgent
from models import Investigation, InvestigationPlan, ExecutiveReport
from tools import SplunkMCPClient

log = logging.getLogger(__name__)

_USER_FIELDS = ("user", "username", "src_user", "account", "subject_user")
_HOST_FIELDS = ("host", "hostname", "dest", "src_host", "computer", "endpoint")
_PRIORITY_MAP = {
    "critical": "critical",
    "high":     "high",
    "medium":   "medium",
    "low":      "low",
    "1":        "critical",
    "2":        "high",
    "3":        "medium",
    "4":        "low",
}


class IncidentCommanderAgent:
    name = "IncidentCommanderAgent"

    def __init__(self, splunk: SplunkMCPClient):
        self.splunk = splunk
        self.identity_agent = IdentityAgent(splunk)
        self.endpoint_agent = EndpointAgent(splunk)
        self.report_agent = ExecutiveReportAgent()

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def run_investigation(self, alert: dict[str, Any]) -> tuple[Investigation, ExecutiveReport]:
        incident_id = (
            f"INC-{datetime.utcnow().strftime('%Y%m%d')}-"
            f"{str(uuid.uuid4())[:8].upper()}"
        )
        log.info("[%s] Starting investigation %s", self.name, incident_id)

        investigation = Investigation(id=incident_id, trigger=alert)

        plan = self._triage(alert)
        investigation.plan = plan
        investigation.status = "investigating"
        log.info(
            "[%s] Triage — Priority: %s | Entities: %s",
            self.name,
            plan.priority,
            [e["value"] for e in plan.entities_to_investigate],
        )

        for entity in plan.entities_to_investigate:
            etype  = entity["type"]
            evalue = entity["value"]

            if etype == "user":
                log.info("[%s] Dispatching IdentityAgent → %s", self.name, evalue)
                report = self.identity_agent.investigate(evalue, context={"alert": alert})
            elif etype == "host":
                log.info("[%s] Dispatching EndpointAgent → %s", self.name, evalue)
                report = self.endpoint_agent.investigate(evalue, context={"alert": alert})
            else:
                log.warning("[%s] Unknown entity type '%s', skipping", self.name, etype)
                continue

            investigation.add_report(report)
            log.info(
                "[%s] %s done — risk: %d | findings: %d",
                self.name, report.agent_name, report.risk_score, len(report.findings),
            )

        log.info("[%s] Generating executive report", self.name)
        exec_report = self.report_agent.generate_report(investigation)
        investigation.status = "closed"
        investigation.closed_at = datetime.utcnow()

        log.info(
            "[%s] %s closed — final risk: %d (%s)",
            self.name, incident_id, exec_report.risk_score, exec_report.severity.upper(),
        )
        return investigation, exec_report

    # ------------------------------------------------------------------
    # Triage — heuristic only, no LLM
    # ------------------------------------------------------------------

    def _triage(self, alert: dict[str, Any]) -> InvestigationPlan:
        flat = self._flatten(alert)
        entities = self._extract_entities(flat)
        priority = self._extract_priority(flat)

        rationale = (
            f"Extracted {len(entities)} entity/entities from alert fields "
            f"({', '.join(f['type'] + ':' + f['value'] for f in entities)}). "
            f"Priority '{priority}' derived from alert severity field."
        )

        return InvestigationPlan(
            entities_to_investigate=entities,
            rationale=rationale,
            priority=priority,
        )

    def _extract_entities(self, flat: dict[str, Any]) -> list[dict]:
        entities: list[dict] = []
        seen: set[str] = set()

        for field in _USER_FIELDS:
            val = str(flat.get(field, "")).strip()
            if val and val not in seen:
                entities.append({"type": "user", "value": val})
                seen.add(val)

        for field in _HOST_FIELDS:
            val = str(flat.get(field, "")).strip()
            if val and val not in seen:
                entities.append({"type": "host", "value": val})
                seen.add(val)

        return entities

    def _extract_priority(self, flat: dict[str, Any]) -> str:
        for field in ("severity", "urgency", "priority", "criticality"):
            raw = str(flat.get(field, "")).lower().strip()
            if raw in _PRIORITY_MAP:
                return _PRIORITY_MAP[raw]
        return "high"

    @staticmethod
    def _flatten(d: dict, prefix: str = "") -> dict:
        out: dict[str, Any] = {}
        for k, v in d.items():
            key = f"{prefix}.{k}" if prefix else k
            if isinstance(v, dict):
                out.update(IncidentCommanderAgent._flatten(v, key))
            else:
                out[key] = v
        return out
