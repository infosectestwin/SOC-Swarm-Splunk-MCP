"""
ExecutiveReportAgent — synthesises agent findings into an executive-level report.

Entirely local — no external LLM or API key required.

Report assembly:
  - title          : derived from severity + primary finding types present
  - executive_summary: template-filled from risk score, entities, top findings
  - key_findings   : top findings by severity (up to 7), formatted for executives
  - timeline       : chronological list of all findings
  - recommendations: selected from a keyword-matching rule table
"""
from __future__ import annotations

import logging
from typing import Any

from config import settings
from models import Investigation, ExecutiveReport, AgentReport, Finding

log = logging.getLogger(__name__)

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# Maps title/description keywords to concrete recommendations.
_RECOMMENDATION_RULES: list[tuple[tuple[str, ...], str]] = [
    (
        ("brute force", "login fail", "password"),
        "Reset credentials for all affected accounts and review account lockout policy thresholds.",
    ),
    (
        ("new external ip", "unusual ip", "new ip", "account compromise"),
        "Terminate all active sessions for the affected account and enforce re-authentication with MFA.",
    ),
    (
        ("mfa fail", "mfa bypass", "mfa fatigue", "push-bombing"),
        "Investigate MFA bypass attempts; contact the account owner to verify ownership and re-enrol authenticator.",
    ),
    (
        ("encoded", "powershell", "obfuscat"),
        "Isolate the affected endpoint immediately and initiate malware triage.",
    ),
    (
        ("local admin", "privilege", "group member"),
        "Audit all local administrator accounts; remove any unauthorised memberships.",
    ),
    (
        ("scheduled task",),
        "Review and remove all unauthorised scheduled tasks from affected hosts.",
    ),
    (
        ("outbound", "external ip", "c2", "beacon", "exfiltrat"),
        "Block identified external IPs at the perimeter firewall and proxy; review DNS logs for related domains.",
    ),
]

_ALWAYS_RECOMMEND = [
    "Preserve all relevant Splunk logs and endpoint artefacts for forensic investigation.",
    "Engage the incident response team if risk score exceeds 60.",
]


class ExecutiveReportAgent:
    name = "ExecutiveReportAgent"

    def generate_report(self, investigation: Investigation) -> ExecutiveReport:
        log.info("[%s] Generating report for incident %s", self.name, investigation.id)

        all_findings = self._collect_findings(investigation.reports)
        risk_score = investigation.overall_risk_score()
        severity = self._risk_to_severity(risk_score)
        affected = list({r.entity for r in investigation.reports})

        title = self._build_title(investigation.id, severity, all_findings)
        summary = self._build_executive_summary(
            investigation, all_findings, severity, risk_score, affected
        )
        key_findings = self._select_key_findings(all_findings)
        timeline = self._build_timeline(all_findings)
        recommendations = self._derive_recommendations(all_findings)

        return ExecutiveReport(
            incident_id=investigation.id,
            title=title,
            severity=severity,
            executive_summary=summary,
            timeline=timeline,
            affected_entities=affected,
            key_findings=key_findings,
            risk_score=risk_score,
            recommendations=recommendations,
        )

    # ------------------------------------------------------------------
    # Assembly helpers
    # ------------------------------------------------------------------

    def _collect_findings(self, reports: list[AgentReport]) -> list[Finding]:
        findings = []
        for r in reports:
            findings.extend(r.findings)
        return sorted(findings, key=lambda f: f.timestamp)

    def _risk_to_severity(self, score: int) -> str:
        if score >= settings.risk_score_threshold_critical:
            return "critical"
        if score >= settings.risk_score_threshold_high:
            return "high"
        if score >= 40:
            return "medium"
        return "low"

    def _build_title(self, incident_id: str, severity: str, findings: list[Finding]) -> str:
        if not findings:
            return f"Security Incident — {incident_id}"

        # Use the highest-severity finding's title as the anchor
        for sev in _SEVERITY_ORDER:
            for f in findings:
                if f.severity == sev:
                    short = f.title[:60].rstrip()
                    return f"{severity.upper()}: {short} [{incident_id}]"

        return f"Security Incident — {incident_id}"

    def _build_executive_summary(
        self,
        investigation: Investigation,
        findings: list[Finding],
        severity: str,
        risk_score: int,
        affected: list[str],
    ) -> str:
        entity_str = ", ".join(f"'{e}'" for e in affected[:4])
        if len(affected) > 4:
            entity_str += f" and {len(affected) - 4} other(s)"

        critical_count = sum(1 for f in findings if f.severity == "critical")
        high_count = sum(1 for f in findings if f.severity == "high")

        severity_phrase = {
            "critical": "a critical security incident requiring immediate containment",
            "high":     "a high-severity security event requiring prompt investigation",
            "medium":   "a medium-severity security concern warranting investigation",
            "low":      "a low-severity security observation for review",
        }.get(severity, "a security event")

        lines = [
            f"This incident represents {severity_phrase}. "
            f"The overall risk score is {risk_score}/100.",
        ]

        if affected:
            lines.append(
                f"The investigation covered {len(affected)} entity/entities: {entity_str}."
            )

        if critical_count or high_count:
            lines.append(
                f"Analysis identified {critical_count} critical and {high_count} high-severity "
                f"finding(s) across {len(findings)} total checks performed."
            )
        else:
            lines.append(
                f"Analysis identified {len(findings)} finding(s); no critical or high-severity "
                "indicators were confirmed."
            )

        trigger_desc = investigation.trigger.get("description", "")
        if trigger_desc:
            lines.append(f"Trigger: {trigger_desc[:200]}")

        return " ".join(lines)

    def _select_key_findings(self, findings: list[Finding], max_findings: int = 7) -> list[str]:
        ordered = sorted(
            (f for f in findings if f.severity != "info"),
            key=lambda f: _SEVERITY_ORDER.index(f.severity),
        )
        result = []
        for f in ordered[:max_findings]:
            result.append(f"[{f.severity.upper()}] {f.title}: {f.description}")
        if not result:
            result.append("No actionable findings identified in this search window.")
        return result

    def _build_timeline(self, findings: list[Finding]) -> str:
        if not findings:
            return "No events recorded."
        lines = []
        for f in findings:
            ts = f.timestamp.strftime("%Y-%m-%d %H:%M UTC")
            lines.append(f"- **{ts}** [{f.severity.upper()}] {f.title} ({f.agent})")
        return "\n".join(lines)

    def _derive_recommendations(self, findings: list[Finding]) -> list[str]:
        combined_text = " ".join(
            f"{f.title} {f.description}".lower() for f in findings
        )
        recs: list[str] = []
        seen: set[str] = set()

        for keywords, recommendation in _RECOMMENDATION_RULES:
            if any(kw in combined_text for kw in keywords):
                if recommendation not in seen:
                    recs.append(recommendation)
                    seen.add(recommendation)

        for rec in _ALWAYS_RECOMMEND:
            if rec not in seen:
                recs.append(rec)

        return recs[:6]
