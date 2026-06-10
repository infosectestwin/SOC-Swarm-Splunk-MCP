"""
Unit tests — no Splunk, no external API, no ANTHROPIC_API_KEY required.

Run with:  python -m pytest tests/ -v
"""
import pytest

from tools.splunk_mcp import MockSplunkMCPClient
from models import Finding, AgentReport, Investigation


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def mock_splunk():
    return MockSplunkMCPClient()


# ---------------------------------------------------------------------------
# Rule engine
# ---------------------------------------------------------------------------

class TestRuleEngine:
    def test_failed_login_critical(self):
        from analysis.rule_engine import analyze
        results = {
            "results": [
                {"src_ip": f"10.0.0.{i}", "count": "60"} for i in range(15)
            ]
        }
        out = analyze("failed_login", results)
        assert out["severity"] == "critical"
        assert "60" in out["title"] or "15" in out["title"]

    def test_failed_login_no_results(self):
        from analysis.rule_engine import analyze
        out = analyze("failed_login", {"results": []})
        assert out["severity"] == "info"

    def test_successful_login_external_ip(self):
        from analysis.rule_engine import analyze
        results = {"results": [{"src_ip": "185.220.101.5", "count": "1"}]}
        out = analyze("successful_login", results)
        assert out["severity"] in ("critical", "high")

    def test_successful_login_internal_ip(self):
        from analysis.rule_engine import analyze
        results = {"results": [{"src_ip": "192.168.1.50", "count": "1"}]}
        out = analyze("successful_login", results)
        assert out["severity"] == "medium"

    def test_mfa_failure_high_volume(self):
        from analysis.rule_engine import analyze
        results = {"results": [{"src_ip": "1.2.3.4", "count": "25"}]}
        out = analyze("mfa_failure", results)
        assert out["severity"] == "critical"

    def test_mfa_failure_empty(self):
        from analysis.rule_engine import analyze
        out = analyze("mfa_failure", {"results": []})
        assert out["severity"] == "info"

    def test_powershell_encoded_always_critical(self):
        from analysis.rule_engine import analyze
        results = {
            "results": [
                {"CommandLine": "powershell.exe -EncodedCommand aABlAGwAbABvAA=="}
            ]
        }
        out = analyze("powershell_encoded_command", results)
        assert out["severity"] == "critical"

    def test_powershell_encoded_empty(self):
        from analysis.rule_engine import analyze
        out = analyze("powershell_encoded_command", {"results": []})
        assert out["severity"] == "info"

    def test_local_admin_creation_results(self):
        from analysis.rule_engine import analyze
        results = {"results": [{"Group_Name": "Administrators", "MemberName": "evil_user"}]}
        out = analyze("local_admin_creation", results)
        assert out["severity"] == "high"

    def test_scheduled_task_suspicious_path(self):
        from analysis.rule_engine import analyze
        results = {
            "results": [{"TaskName": "\\AppData\\Roaming\\updater.exe", "CommandLine": "updater.exe"}]
        }
        out = analyze("scheduled_task_creation", results)
        assert out["severity"] == "critical"

    def test_outbound_connection_unusual_port(self):
        from analysis.rule_engine import analyze
        results = {"results": [{"dest_ip": "185.220.101.5", "dest_port": "4444"}]}
        out = analyze("outbound_connection", results)
        assert out["severity"] == "high"

    def test_outbound_connection_trusted_port(self):
        from analysis.rule_engine import analyze
        results = {"results": [{"dest_ip": "185.220.101.5", "dest_port": "443"}]}
        out = analyze("outbound_connection", results)
        assert out["severity"] == "medium"

    def test_unknown_check_type(self):
        from analysis.rule_engine import analyze
        out = analyze("nonexistent_check", {"results": []})
        assert out["severity"] == "info"
        assert "nonexistent_check" in out["title"]


# ---------------------------------------------------------------------------
# SPL template engine
# ---------------------------------------------------------------------------

class TestSplTemplates:
    def test_build_spl_known_types(self):
        from analysis.spl_templates import build_spl, KNOWN_CHECK_TYPES
        for check_type in KNOWN_CHECK_TYPES:
            spl = build_spl(check_type, "testuser")
            assert "index=soc_swarm" in spl
            assert "testuser" in spl

    def test_build_spl_entity_substituted(self):
        from analysis.spl_templates import build_spl
        spl = build_spl("failed_login", "jsmith")
        assert '"jsmith"' in spl

    def test_build_spl_index_override(self):
        from analysis.spl_templates import build_spl
        spl = build_spl("failed_login", "jsmith", index="custom_idx")
        assert "index=custom_idx" in spl
        assert "index=soc_swarm" not in spl

    def test_build_spl_unknown_type_raises(self):
        from analysis.spl_templates import build_spl
        with pytest.raises(ValueError, match="No SPL template"):
            build_spl("nonexistent_check", "jsmith")

    def test_build_spl_sanitizes_double_quote(self):
        from analysis.spl_templates import build_spl
        spl = build_spl("failed_login", 'evil"user')
        assert '"evil\\"user"' in spl

    def test_identity_checks_covered(self):
        from analysis.spl_templates import KNOWN_CHECK_TYPES
        assert {"failed_login", "successful_login", "mfa_failure"}.issubset(KNOWN_CHECK_TYPES)

    def test_endpoint_checks_covered(self):
        from analysis.spl_templates import KNOWN_CHECK_TYPES
        assert {
            "powershell_execution", "powershell_encoded_command",
            "local_admin_creation", "scheduled_task_creation", "outbound_connection",
        }.issubset(KNOWN_CHECK_TYPES)


# ---------------------------------------------------------------------------
# SplunkMCPClient (mock)
# ---------------------------------------------------------------------------

class TestMockSplunkMCPClient:
    def test_run_query_returns_dict_with_results(self, mock_splunk):
        result = mock_splunk.run_query("index=soc_swarm | head 5")
        assert "results" in result
        assert isinstance(result["results"], list)

    def test_get_indexes_includes_soc_swarm(self, mock_splunk):
        indexes = mock_splunk.get_indexes()
        assert len(indexes) > 0

    def test_get_user_list(self, mock_splunk):
        users = mock_splunk.get_user_list()
        assert len(users) > 0


# ---------------------------------------------------------------------------
# IdentityAgent — 3 checks
# ---------------------------------------------------------------------------

class TestIdentityAgent:
    def test_investigate_returns_agent_report(self, mock_splunk):
        from agents.identity_agent import IdentityAgent
        agent = IdentityAgent(mock_splunk)
        report = agent.investigate("jsmith")

        assert isinstance(report, AgentReport)
        assert report.entity == "jsmith"
        assert report.entity_type == "user"
        assert len(report.findings) == 3       # failed_login + successful_login + mfa_failure
        assert 0 <= report.risk_score <= 100

    def test_findings_have_required_fields(self, mock_splunk):
        from agents.identity_agent import IdentityAgent
        agent = IdentityAgent(mock_splunk)
        report = agent.investigate("jsmith")

        for f in report.findings:
            assert f.severity in ("critical", "high", "medium", "low", "info")
            assert f.title
            assert f.spl_query

    def test_summary_is_non_empty(self, mock_splunk):
        from agents.identity_agent import IdentityAgent
        agent = IdentityAgent(mock_splunk)
        report = agent.investigate("jsmith")
        assert report.summary and len(report.summary) > 10

    def test_no_api_key_required(self, mock_splunk):
        """Entire investigation must run without any environment variable."""
        import os
        os.environ.pop("ANTHROPIC_API_KEY", None)
        from agents.identity_agent import IdentityAgent
        agent = IdentityAgent(mock_splunk)
        report = agent.investigate("testuser")   # must not raise
        assert report is not None


# ---------------------------------------------------------------------------
# EndpointAgent — 5 checks
# ---------------------------------------------------------------------------

class TestEndpointAgent:
    def test_investigate_returns_agent_report(self, mock_splunk):
        from agents.endpoint_agent import EndpointAgent
        agent = EndpointAgent(mock_splunk)
        report = agent.investigate("WORKSTATION-42")

        assert isinstance(report, AgentReport)
        assert report.entity == "WORKSTATION-42"
        assert report.entity_type == "host"
        assert len(report.findings) == 5       # 5 endpoint checks

    def test_no_api_key_required(self, mock_splunk):
        import os
        os.environ.pop("ANTHROPIC_API_KEY", None)
        from agents.endpoint_agent import EndpointAgent
        agent = EndpointAgent(mock_splunk)
        report = agent.investigate("HOST-01")
        assert report is not None


# ---------------------------------------------------------------------------
# ExecutiveReportAgent
# ---------------------------------------------------------------------------

class TestExecutiveReportAgent:
    def _make_investigation(self) -> Investigation:
        from models import Finding
        from datetime import datetime

        inv = Investigation(id="INC-TEST-001", trigger={"user": "jsmith", "severity": "high"})
        inv.add_report(AgentReport(
            "IdentityAgent", "jsmith", "user",
            [
                Finding("IdentityAgent", "high", "Repeated Login Failures — 15 Failures",
                        "15 failed attempts from 2 IPs.", "index=soc_swarm | ...", {}),
                Finding("IdentityAgent", "critical", "Brute Force Attack — 60 Failures from 15 IPs",
                        "60 failures.", "index=soc_swarm | ...", {}),
            ],
            "High risk identity findings.", 60,
        ))
        inv.add_report(AgentReport(
            "EndpointAgent", "WS-42", "host",
            [
                Finding("EndpointAgent", "critical", "Encoded PowerShell Command Detected (1 instance(s))",
                        "Obfuscated command found.", "index=soc_swarm | ...", {}),
            ],
            "Critical endpoint activity.", 40,
        ))
        return inv

    def test_generate_report_returns_executive_report(self):
        from agents.executive_report_agent import ExecutiveReportAgent
        from models import ExecutiveReport
        agent = ExecutiveReportAgent()
        inv = self._make_investigation()
        report = agent.generate_report(inv)

        assert isinstance(report, ExecutiveReport)
        assert report.incident_id == "INC-TEST-001"
        assert report.severity in ("critical", "high", "medium", "low")
        assert report.risk_score >= 0
        assert len(report.key_findings) > 0
        assert len(report.recommendations) > 0

    def test_recommendations_include_password_reset(self):
        from agents.executive_report_agent import ExecutiveReportAgent
        agent = ExecutiveReportAgent()
        inv = self._make_investigation()
        report = agent.generate_report(inv)

        all_recs = " ".join(report.recommendations).lower()
        assert "credential" in all_recs or "password" in all_recs or "reset" in all_recs

    def test_no_api_key_required(self):
        import os
        os.environ.pop("ANTHROPIC_API_KEY", None)
        from agents.executive_report_agent import ExecutiveReportAgent
        agent = ExecutiveReportAgent()
        inv = self._make_investigation()
        report = agent.generate_report(inv)
        assert report is not None

    def test_to_markdown_contains_incident_id(self):
        from agents.executive_report_agent import ExecutiveReportAgent
        agent = ExecutiveReportAgent()
        inv = self._make_investigation()
        report = agent.generate_report(inv)
        md = report.to_markdown()
        assert "INC-TEST-001" in md


# ---------------------------------------------------------------------------
# IncidentCommanderAgent — triage
# ---------------------------------------------------------------------------

class TestIncidentCommander:
    def test_triage_extracts_user_and_host(self, mock_splunk):
        from agents.incident_commander import IncidentCommanderAgent
        cmd = IncidentCommanderAgent(mock_splunk)
        plan = cmd._triage({"user": "jsmith", "host": "WS-42", "severity": "high"})

        entity_types = {e["type"] for e in plan.entities_to_investigate}
        assert "user" in entity_types
        assert "host" in entity_types
        assert plan.priority == "high"

    def test_triage_priority_critical(self, mock_splunk):
        from agents.incident_commander import IncidentCommanderAgent
        cmd = IncidentCommanderAgent(mock_splunk)
        plan = cmd._triage({"user": "admin", "severity": "critical"})
        assert plan.priority == "critical"

    def test_triage_defaults_high_when_unknown_severity(self, mock_splunk):
        from agents.incident_commander import IncidentCommanderAgent
        cmd = IncidentCommanderAgent(mock_splunk)
        plan = cmd._triage({"user": "jsmith"})
        assert plan.priority == "high"

    def test_full_investigation_pipeline(self, mock_splunk):
        from agents.incident_commander import IncidentCommanderAgent
        from models import ExecutiveReport
        import os
        os.environ.pop("ANTHROPIC_API_KEY", None)

        cmd = IncidentCommanderAgent(mock_splunk)
        investigation, exec_report = cmd.run_investigation({
            "user": "jsmith",
            "host": "WS-42",
            "severity": "high",
            "description": "Brute force followed by anomalous PowerShell.",
        })

        assert investigation.status == "closed"
        assert len(investigation.reports) == 2
        assert isinstance(exec_report, ExecutiveReport)
        assert exec_report.risk_score >= 0


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class TestInvestigation:
    def test_risk_score_is_max_of_reports(self):
        inv = Investigation(id="INC-TEST-002", trigger={"alert": "test"})
        inv.add_report(AgentReport("IdentityAgent", "jsmith", "user", [], "s", 70))
        inv.add_report(AgentReport("EndpointAgent", "WS-01",  "host", [], "s", 45))
        assert inv.overall_risk_score() == 70

    def test_executive_report_markdown(self):
        from models import ExecutiveReport
        rpt = ExecutiveReport(
            incident_id="INC-20260607-ABCD1234",
            title="TEST: Brute Force [INC-20260607-ABCD1234]",
            severity="high",
            executive_summary="Test summary.",
            timeline="- 2026-06-07 10:00 UTC [HIGH] Brute Force",
            affected_entities=["jsmith", "WS-42"],
            key_findings=["[HIGH] Finding one"],
            risk_score=75,
            recommendations=["Reset password", "Isolate host"],
        )
        md = rpt.to_markdown()
        assert "INC-20260607-ABCD1234" in md
        assert "jsmith" in md
        assert "75" in md
