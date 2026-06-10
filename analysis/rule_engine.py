"""
Rule-based analysis engine — no external LLM required.

Each analyzer receives a raw Splunk results dict:
    {"results": [{"field": "value", ...}, ...], "result_count": N, "query": "..."}

and returns:
    {"severity": str, "title": str, "description": str}

Severity ladder:  critical > high > medium > low > info
"""
from __future__ import annotations

from typing import Any, Callable


# ---------------------------------------------------------------------------
# Field extraction helpers
# ---------------------------------------------------------------------------

def _rows(results: dict) -> list[dict]:
    return results.get("results", [])


def _row_count(results: dict) -> int:
    rows = _rows(results)
    explicit = results.get("result_count", len(rows))
    return max(int(explicit), len(rows))


def _int_field(row: dict, *field_names: str, default: int = 0) -> int:
    for name in field_names:
        val = row.get(name)
        if val is not None:
            try:
                return int(float(str(val)))
            except (ValueError, TypeError):
                pass
    return default


def _str_field(row: dict, *field_names: str, default: str = "") -> str:
    for name in field_names:
        val = row.get(name)
        if val:
            return str(val)
    return default


def _max_count(rows: list[dict]) -> int:
    return max(
        (_int_field(r, "count", "Count", "failure_count", "success_count") for r in rows),
        default=0,
    )


def _unique_values(rows: list[dict], *fields: str) -> set[str]:
    seen: set[str] = set()
    for row in rows:
        for field in fields:
            val = row.get(field)
            if val:
                seen.add(str(val))
    return seen


def _any_field_contains(rows: list[dict], substring: str, *fields: str) -> bool:
    sub = substring.lower()
    for row in rows:
        for field in fields:
            if sub in str(row.get(field, "")).lower():
                return True
    return False


def _is_external_ip(ip: str) -> bool:
    """Heuristic: treat RFC-1918 and loopback as internal, everything else external."""
    private_prefixes = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                        "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                        "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                        "172.30.", "172.31.", "192.168.", "127.", "169.254.")
    return not any(ip.startswith(p) for p in private_prefixes)


# ---------------------------------------------------------------------------
# Identity analyzers
# ---------------------------------------------------------------------------

def _analyze_failed_login(results: dict) -> dict:
    rows = _rows(results)
    if not rows:
        return {
            "severity": "info",
            "title": "No Failed Logins Detected",
            "description": "No failed login attempts found in the search window.",
        }

    max_cnt = _max_count(rows)
    # If count fields are missing, treat each row as one event
    if max_cnt == 0:
        max_cnt = len(rows)

    unique_ips = _unique_values(rows, "src_ip", "src", "clientip")
    ip_count = len(unique_ips)
    external_ips = {ip for ip in unique_ips if ip and _is_external_ip(ip)}

    if max_cnt > 50 or ip_count > 10:
        return {
            "severity": "critical",
            "title": f"Brute Force Attack — {max_cnt} Failures from {ip_count} IP(s)",
            "description": (
                f"Detected {max_cnt} failed login attempts across {ip_count} source IP(s)"
                + (f", including {len(external_ips)} external IP(s)" if external_ips else "")
                + ". Volume is consistent with an automated brute force or password spray attack."
            ),
        }
    if max_cnt > 10:
        return {
            "severity": "high",
            "title": f"Repeated Login Failures — {max_cnt} Failures",
            "description": (
                f"Found {max_cnt} failed login attempts from {ip_count} source IP(s). "
                "Volume suggests automated credential testing."
            ),
        }
    if max_cnt > 3:
        return {
            "severity": "medium",
            "title": f"Multiple Login Failures — {max_cnt} Failures",
            "description": (
                f"Found {max_cnt} failed login attempts from {ip_count} source IP(s). "
                "May indicate manual password guessing or a misconfigured application."
            ),
        }
    return {
        "severity": "low",
        "title": f"Low-Volume Login Failures ({max_cnt})",
        "description": (
            f"Small number of failed logins detected ({max_cnt} attempt(s) from {ip_count} IP(s)). "
            "Likely benign, but worth noting."
        ),
    }


def _analyze_successful_login(results: dict) -> dict:
    rows = _rows(results)
    if not rows:
        return {
            "severity": "info",
            "title": "No Anomalous Successful Logins",
            "description": "No successful logins from new or unusual IP addresses found.",
        }

    unique_ips = _unique_values(rows, "src_ip", "src", "clientip")
    external_ips = {ip for ip in unique_ips if ip and _is_external_ip(ip)}
    new_ip_count = len(rows)

    if len(external_ips) > 3:
        return {
            "severity": "critical",
            "title": f"Account Compromise Likely — Logins from {len(external_ips)} New External IPs",
            "description": (
                f"Successful logins recorded from {len(external_ips)} previously unseen external IP(s). "
                "Multiple new external origins strongly suggest credential compromise."
            ),
        }
    if external_ips:
        ip_list = ", ".join(sorted(external_ips)[:3])
        return {
            "severity": "high",
            "title": f"Login from New External IP(s): {ip_list}",
            "description": (
                f"Successful authentication from {len(external_ips)} new external IP(s) ({ip_list}). "
                "Verify with the account owner whether this login was authorised."
            ),
        }
    if new_ip_count > 0:
        return {
            "severity": "medium",
            "title": f"Login from {new_ip_count} Previously Unseen IP(s)",
            "description": (
                f"Successful login from {new_ip_count} IP address(es) not seen in the past 30 days. "
                "IPs appear internal — may indicate VPN, travel, or new device."
            ),
        }
    return {
        "severity": "info",
        "title": "No New-IP Logins",
        "description": "All successful logins originated from known IP addresses.",
    }


def _analyze_mfa_failure(results: dict) -> dict:
    rows = _rows(results)
    if not rows:
        return {
            "severity": "info",
            "title": "No MFA Failures Detected",
            "description": "No multi-factor authentication failures found in the search window.",
        }

    max_cnt = _max_count(rows)
    if max_cnt == 0:
        max_cnt = len(rows)

    unique_ips = _unique_values(rows, "src_ip", "src", "clientip")

    if max_cnt > 20:
        return {
            "severity": "critical",
            "title": f"MFA Bypass Attempt — {max_cnt} Failures",
            "description": (
                f"Detected {max_cnt} MFA failures from {len(unique_ips)} IP(s). "
                "High volume suggests MFA fatigue attack or automated bypass tooling."
            ),
        }
    if max_cnt > 5:
        return {
            "severity": "high",
            "title": f"Repeated MFA Failures — {max_cnt} Failures",
            "description": (
                f"Found {max_cnt} MFA failures from {len(unique_ips)} source IP(s). "
                "May indicate MFA push-bombing or token replay attempt."
            ),
        }
    if max_cnt > 1:
        return {
            "severity": "medium",
            "title": f"Multiple MFA Failures ({max_cnt})",
            "description": (
                f"Detected {max_cnt} MFA failures. "
                "Could indicate user error or a targeted authentication attempt."
            ),
        }
    return {
        "severity": "low",
        "title": "Single MFA Failure",
        "description": "One MFA failure recorded. Likely user error; monitor for recurrence.",
    }


# ---------------------------------------------------------------------------
# Endpoint analyzers
# ---------------------------------------------------------------------------

def _analyze_powershell_execution(results: dict) -> dict:
    rows = _rows(results)
    if not rows:
        return {
            "severity": "info",
            "title": "No PowerShell Execution Detected",
            "description": "No PowerShell process creation events found in the search window.",
        }

    process_fields = ("New_Process_Name", "process", "Process_Name", "process_name")
    parent_fields = ("Creator_Process_Name", "parent_process", "ParentImage")

    # Check for suspicious parent processes (Office apps, scripting hosts, etc.)
    suspicious_parents = {
        "winword.exe", "excel.exe", "outlook.exe", "mshta.exe",
        "wscript.exe", "cscript.exe", "explorer.exe",
    }
    bad_parent = any(
        any(p in _str_field(r, *parent_fields).lower() for p in suspicious_parents)
        for r in rows
    )

    if bad_parent:
        return {
            "severity": "critical",
            "title": "PowerShell Spawned from Suspicious Parent Process",
            "description": (
                "PowerShell was launched by a potentially malicious parent process "
                "(e.g., Office application or scripting host). This is a common "
                "initial access and execution technique."
            ),
        }

    exec_count = _row_count(results)
    if exec_count > 20:
        return {
            "severity": "high",
            "title": f"High-Volume PowerShell Execution ({exec_count} events)",
            "description": (
                f"Detected {exec_count} PowerShell execution events. "
                "Elevated volume may indicate scripted malicious activity."
            ),
        }

    return {
        "severity": "medium",
        "title": f"PowerShell Execution Observed ({exec_count} event(s))",
        "description": (
            f"Found {exec_count} PowerShell process creation event(s). "
            "Review command lines to determine if activity is authorised."
        ),
    }


def _analyze_powershell_encoded_command(results: dict) -> dict:
    rows = _rows(results)
    if not rows:
        return {
            "severity": "info",
            "title": "No Encoded PowerShell Commands Detected",
            "description": "No PowerShell -EncodedCommand usage found in the search window.",
        }

    cmd_fields = ("CommandLine", "command_line", "cmdline", "CommandLine_1")
    enc_indicators = ("-encodedcommand", "-enc ", "-e ", "frombase64string")

    encoded_rows = [
        r for r in rows
        if any(ind in _str_field(r, *cmd_fields).lower() for ind in enc_indicators)
    ]

    count = len(encoded_rows) if encoded_rows else _row_count(results)

    return {
        "severity": "critical",
        "title": f"Encoded PowerShell Command Detected ({count} instance(s))",
        "description": (
            f"Found {count} PowerShell execution event(s) using Base64 encoding or "
            "-EncodedCommand flag. Obfuscated commands are a strong indicator of "
            "malicious activity and should be decoded and reviewed immediately."
        ),
    }


def _analyze_local_admin_creation(results: dict) -> dict:
    rows = _rows(results)
    if not rows:
        return {
            "severity": "info",
            "title": "No Local Admin Account Creation Detected",
            "description": "No local administrator group membership changes found.",
        }

    group_fields = ("Group_Name", "group_name", "TargetUserName", "MemberName")
    admin_rows = [
        r for r in rows
        if "administrator" in _str_field(r, *group_fields).lower()
        or "admin" in _str_field(r, *group_fields).lower()
    ]
    count = len(admin_rows) if admin_rows else _row_count(results)

    return {
        "severity": "high",
        "title": f"Local Administrator Account Created or Modified ({count} event(s))",
        "description": (
            f"Detected {count} event(s) involving local administrator group membership. "
            "Unauthorised privilege escalation to local admin is a common persistence "
            "and lateral movement technique."
        ),
    }


def _analyze_scheduled_task_creation(results: dict) -> dict:
    rows = _rows(results)
    if not rows:
        return {
            "severity": "info",
            "title": "No Suspicious Scheduled Task Creation Detected",
            "description": "No scheduled task creation events found in the search window.",
        }

    task_fields = ("TaskName", "task_name", "CommandLine", "TaskContent")
    suspicious_paths = ("temp", "appdata", "roaming", "public", "programdata")
    system_task_paths = ("\\microsoft\\windows\\", "\\microsoft\\office\\")

    suspicious_rows = [
        r for r in rows
        if any(p in _str_field(r, *task_fields).lower() for p in suspicious_paths)
        and not any(s in _str_field(r, *task_fields).lower() for s in system_task_paths)
    ]

    count = _row_count(results)

    if suspicious_rows:
        return {
            "severity": "critical",
            "title": f"Scheduled Task in Suspicious Path ({len(suspicious_rows)} event(s))",
            "description": (
                f"Detected {len(suspicious_rows)} scheduled task(s) with executables "
                "in user-writable paths (Temp, AppData, ProgramData). "
                "This is a common persistence mechanism used by malware."
            ),
        }

    return {
        "severity": "high",
        "title": f"Scheduled Task Created ({count} event(s))",
        "description": (
            f"Found {count} scheduled task creation event(s). "
            "Review task names and executables to verify they are authorised."
        ),
    }


def _analyze_outbound_connection(results: dict) -> dict:
    rows = _rows(results)
    if not rows:
        return {
            "severity": "info",
            "title": "No Suspicious Outbound Connections Detected",
            "description": "No unusual outbound network connections found in the search window.",
        }

    trusted_ports = {80, 443, 8080, 8443, 25, 587, 22, 53, 123}
    dest_port_fields = ("dest_port", "DestinationPort", "dst_port", "port")
    dest_ip_fields = ("dest_ip", "dest", "DestinationIp", "dst_ip")

    external_rows = [
        r for r in rows
        if _is_external_ip(_str_field(r, *dest_ip_fields))
    ]
    unusual_port_rows = [
        r for r in rows
        if _int_field(r, *dest_port_fields) not in trusted_ports
        and _int_field(r, *dest_port_fields) > 0
    ]

    ext_count = len(external_rows) if external_rows else _row_count(results)
    unusual_count = len(unusual_port_rows)

    if unusual_count > 0 and external_rows:
        return {
            "severity": "high",
            "title": f"Outbound Connection to External IP on Unusual Port ({unusual_count} event(s))",
            "description": (
                f"Detected {unusual_count} outbound connection(s) to external destination(s) "
                "on non-standard ports. This pattern is consistent with C2 beaconing, "
                "data exfiltration, or reverse shell activity."
            ),
        }
    if external_rows:
        return {
            "severity": "medium",
            "title": f"Outbound Connections to External IPs ({ext_count} event(s))",
            "description": (
                f"Found {ext_count} outbound connection event(s) to external IPs. "
                "Ports appear standard; review destination IPs against threat intelligence."
            ),
        }
    return {
        "severity": "low",
        "title": f"Outbound Network Activity Observed ({_row_count(results)} event(s))",
        "description": (
            f"Detected {_row_count(results)} outbound connection(s) to internal destinations. "
            "No external IPs identified."
        ),
    }


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

_ANALYZERS: dict[str, Callable[[dict], dict]] = {
    # Identity
    "failed_login":            _analyze_failed_login,
    "successful_login":        _analyze_successful_login,
    "mfa_failure":             _analyze_mfa_failure,
    # Endpoint
    "powershell_execution":         _analyze_powershell_execution,
    "powershell_encoded_command":   _analyze_powershell_encoded_command,
    "local_admin_creation":         _analyze_local_admin_creation,
    "scheduled_task_creation":      _analyze_scheduled_task_creation,
    "outbound_connection":          _analyze_outbound_connection,
}


def analyze(check_type: str, results: dict[str, Any]) -> dict[str, str]:
    """
    Dispatch to the appropriate rule analyzer for check_type.
    Always returns {"severity": str, "title": str, "description": str}.
    """
    fn = _ANALYZERS.get(check_type)
    if fn is None:
        return {
            "severity": "info",
            "title": f"No analyzer for '{check_type}'",
            "description": f"Check type '{check_type}' has no registered rule analyzer.",
        }
    return fn(results)


# ---------------------------------------------------------------------------
# Summary builder (replaces _build_summary calls that previously used Claude)
# ---------------------------------------------------------------------------

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def build_summary(entity: str, entity_type: str, findings: list) -> str:
    """
    Generate a deterministic plain-English summary from a list of Finding objects.
    findings must have .severity and .title attributes.
    """
    if not findings:
        return (
            f"No significant activity detected for {entity_type} '{entity}'. "
            "All checks returned no results within the search window."
        )

    by_sev: dict[str, list] = {s: [] for s in _SEVERITY_ORDER}
    for f in findings:
        by_sev.setdefault(f.severity, []).append(f)

    critical = by_sev["critical"]
    high = by_sev["high"]
    medium = by_sev["medium"]

    if critical:
        titles = "; ".join(f.title for f in critical[:2])
        return (
            f"CRITICAL activity detected for {entity_type} '{entity}': {titles}. "
            f"{len(critical)} critical and {len(high)} high severity finding(s) identified. "
            "Immediate containment and investigation required."
        )
    if high:
        titles = "; ".join(f.title for f in high[:2])
        return (
            f"High-severity findings for {entity_type} '{entity}': {titles}. "
            f"{len(high)} high severity finding(s) identified. "
            "Prompt investigation and validation recommended."
        )
    if medium:
        titles = "; ".join(f.title for f in medium[:2])
        return (
            f"Medium-severity activity observed for {entity_type} '{entity}': {titles}. "
            "No immediately critical findings; further monitoring and review advised."
        )

    return (
        f"Investigation of {entity_type} '{entity}' found only low-severity or "
        "informational activity. No immediate action required."
    )
