from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class Finding:
    agent: str
    severity: str          # critical | high | medium | low | info
    title: str
    description: str
    spl_query: str
    raw_results: dict[str, Any]
    timestamp: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "agent": self.agent,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "spl_query": self.spl_query,
            "result_count": len(self.raw_results.get("results", [])),
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class AgentReport:
    agent_name: str
    entity: str            # username or hostname investigated
    entity_type: str       # "user" | "host"
    findings: list[Finding]
    summary: str
    risk_score: int        # 0–100
    raw_evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def highest_severity(self) -> str:
        order = ["critical", "high", "medium", "low", "info"]
        for sev in order:
            if any(f.severity == sev for f in self.findings):
                return sev
        return "info"

    def to_dict(self) -> dict:
        return {
            "agent_name": self.agent_name,
            "entity": self.entity,
            "entity_type": self.entity_type,
            "risk_score": self.risk_score,
            "highest_severity": self.highest_severity,
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary,
        }


@dataclass
class InvestigationPlan:
    entities_to_investigate: list[dict]   # [{"type": "user"|"host", "value": "..."}]
    rationale: str
    priority: str          # critical | high | medium | low


@dataclass
class Investigation:
    id: str
    trigger: dict[str, Any]    # original alert payload
    plan: InvestigationPlan | None = None
    reports: list[AgentReport] = field(default_factory=list)
    status: str = "open"       # open | investigating | closed
    created_at: datetime = field(default_factory=datetime.utcnow)
    closed_at: datetime | None = None

    def add_report(self, report: AgentReport) -> None:
        self.reports.append(report)

    def overall_risk_score(self) -> int:
        if not self.reports:
            return 0
        return max(r.risk_score for r in self.reports)


@dataclass
class ExecutiveReport:
    incident_id: str
    title: str
    severity: str
    executive_summary: str
    timeline: str
    affected_entities: list[str]
    key_findings: list[str]
    risk_score: int
    recommendations: list[str]
    generated_at: datetime = field(default_factory=datetime.utcnow)

    def to_markdown(self) -> str:
        lines = [
            f"# Incident Report — {self.incident_id}",
            f"**Severity:** {self.severity.upper()}  |  **Risk Score:** {self.risk_score}/100",
            f"**Generated:** {self.generated_at.strftime('%Y-%m-%d %H:%M UTC')}",
            "",
            f"## {self.title}",
            "",
            "## Executive Summary",
            self.executive_summary,
            "",
            "## Affected Entities",
        ]
        for e in self.affected_entities:
            lines.append(f"- {e}")
        lines += [
            "",
            "## Key Findings",
        ]
        for i, f in enumerate(self.key_findings, 1):
            lines.append(f"{i}. {f}")
        lines += [
            "",
            "## Timeline",
            self.timeline,
            "",
            "## Recommendations",
        ]
        for i, r in enumerate(self.recommendations, 1):
            lines.append(f"{i}. {r}")
        return "\n".join(lines)
