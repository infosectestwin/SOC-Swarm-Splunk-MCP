"""
Fixed SPL templates for the soc_swarm hackathon dataset.

NOTE: These templates are intentionally optimised for the soc_swarm synthetic
dataset schema.  They are NOT generic Splunk detections and will NOT work
as-is against Windows Security Event Logs, syslog, or other sourcetypes.

Dataset schema
──────────────
Every event has exactly these indexed fields:

    user        username, e.g. "jsmith"
    host        hostname, e.g. "WIN-001"
    source_ip   originating IP address
    event_type  see EVENT_TYPES below — used as the primary filter in all queries
    severity    low | medium | high | critical  (dataset label, not used for scoring)
    details     free-text string, may contain embedded key=value pairs

There are no Windows EventCode fields, no src_ip / dest_ip / Account_Name
top-level fields, and no WinEventLog sourcetype.  Destination IP and port,
parent process, task name, etc. are embedded inside the details string and
must be extracted with rex before the rule engine can see them.

Field-name bridge
─────────────────
The local rule engine (analysis/rule_engine.py) was written against standard
SIEM field names.  Each template renames or rex-extracts the dataset fields so
the rule engine receives the field names it expects:

    source_ip  → src_ip         (identity queries, rename)
    details    → parent_process  (powershell_execution, rex)
    details    → CommandLine     (powershell_encoded_command, rex)
    details    → Group_Name      (local_admin_creation, rex)
    details    → TaskName        (scheduled_task_creation, rex)
    details    → dest_ip         (outbound_connection, rex)
    details    → dest_port       (outbound_connection, rex)
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# Central event_type mapping — single source of truth
# ---------------------------------------------------------------------------

# Maps each check type to the corresponding event_type value in the dataset.
# Agents reference EVENT_TYPES[check_type] rather than hardcoding strings.
EVENT_TYPES: dict[str, str] = {
    "failed_login":               "failed_login",
    "successful_login":           "successful_login",
    "mfa_failure":                "mfa_failure",
    "powershell_execution":       "powershell_execution",
    "powershell_encoded_command": "powershell_encoded_command",
    "local_admin_creation":       "local_admin_creation",
    "scheduled_task_creation":    "scheduled_task_creation",
    "outbound_connection":        "outbound_connection",
}

# ---------------------------------------------------------------------------
# Placeholders
# ---------------------------------------------------------------------------

_IDX = "{INDEX}"
_ENT = "{ENTITY}"

# ---------------------------------------------------------------------------
# SPL templates
# ---------------------------------------------------------------------------

_TEMPLATES: dict[str, str] = {

    # ── Identity checks — filter by the `user` field ─────────────────────────

    # failed_login
    # Aggregates failure count per source IP.
    # `rename source_ip as src_ip` bridges to rule_engine's IP-counting logic.
    # Expected for jsmith: 5 rows (1 IP — 91.108.4.1), failure_count=5 → medium.
    "failed_login": (
        f'index={_IDX} event_type=failed_login user="{_ENT}"'
        f" | stats count as failure_count by source_ip"
        f" | rename source_ip as src_ip"
        f" | sort -failure_count"
    ),

    # successful_login
    # Individual login rows with src_ip renamed for rule_engine external-IP check.
    # Expected for jsmith: 1 row (91.108.4.1 — external RU IP) → high severity.
    "successful_login": (
        f'index={_IDX} event_type=successful_login user="{_ENT}"'
        f" | rename source_ip as src_ip"
        f" | table _time, user, host, src_ip, severity, details"
        f" | sort -_time"
    ),

    # mfa_failure
    # Aggregates MFA failure count per source IP.
    # Expected for jsmith: 4 rows (1 IP — 91.108.4.1), failure_count=4 → medium.
    "mfa_failure": (
        f'index={_IDX} event_type=mfa_failure user="{_ENT}"'
        f" | stats count as failure_count by source_ip"
        f" | rename source_ip as src_ip"
        f" | sort -failure_count"
    ),

    # ── Endpoint checks — filter by the JSON `host` field ───────────────────────
    #
    # IMPORTANT: Splunk's built-in `host` metadata field is set at index time to
    # the hostname of the machine that ran `splunk add oneshot` (the Splunk server
    # itself), NOT the `host` value inside the JSON payload.  Searching with
    # `host="WIN-001"` therefore returns zero results.
    #
    # Fix: `spath input=_raw path=host output=json_host` reads the `host` key
    # directly from the raw JSON string and writes it to a new field `json_host`,
    # which we then filter with `where`.  The initial `event_type=...` filter
    # limits the spath scan to only the relevant event type.

    # powershell_execution
    # Expected for WIN-001: 6 rows (all parent=powershell.exe) → medium.
    "powershell_execution": (
        f"index={_IDX} event_type=powershell_execution"
        f" | spath input=_raw path=host output=json_host"
        f' | where json_host="{_ENT}"'
        f' | rex field=details "parent=(?<parent_process>\\S+)"'
        f" | table _time, user, json_host, source_ip, severity, details, parent_process"
        f" | sort -_time"
    ),

    # powershell_encoded_command
    # Any result is always CRITICAL — obfuscation is never benign.
    # Expected for WIN-001: 1 row (TCPClient reverse shell to 185.220.101.34:4435).
    "powershell_encoded_command": (
        f"index={_IDX} event_type=powershell_encoded_command"
        f" | spath input=_raw path=host output=json_host"
        f' | where json_host="{_ENT}"'
        f' | rex field=details "encoded_cmd=(?<CommandLine>\\S+)"'
        f" | table _time, user, json_host, source_ip, severity, details, CommandLine"
    ),

    # local_admin_creation
    # rex extracts group= → Group_Name so rule_engine detects "administrator".
    # Expected for WIN-001: 1 row (group=Administrators, user svcbackup01) → high.
    "local_admin_creation": (
        f"index={_IDX} event_type=local_admin_creation"
        f" | spath input=_raw path=host output=json_host"
        f' | where json_host="{_ENT}"'
        f' | rex field=details "group=(?<Group_Name>\\S+)"'
        f" | table _time, user, json_host, source_ip, severity, details, Group_Name"
    ),

    # scheduled_task_creation
    # rex extracts task_name= → TaskName for suspicious-path detection.
    # Expected for WIN-001: 1 row (masquerading system task) → high.
    "scheduled_task_creation": (
        f"index={_IDX} event_type=scheduled_task_creation"
        f" | spath input=_raw path=host output=json_host"
        f' | where json_host="{_ENT}"'
        f' | rex field=details "task_name=(?<TaskName>\\S+)"'
        f" | table _time, user, json_host, source_ip, severity, details, TaskName"
    ),

    # outbound_connection
    # rex extracts dst= → dest_ip and dst_port= → dest_port for C2 detection.
    # Expected for WIN-001: 5 rows to 185.220.101.34 on ports 4435/443 → high.
    "outbound_connection": (
        f"index={_IDX} event_type=outbound_connection"
        f" | spath input=_raw path=host output=json_host"
        f' | where json_host="{_ENT}"'
        f' | rex field=details "dst=(?<dest_ip>[^ ]+) dst_port=(?<dest_port>\\d+)"'
        f" | table _time, user, json_host, source_ip, severity, details, dest_ip, dest_port"
        f" | sort -_time"
    ),
}


# ---------------------------------------------------------------------------
# Public helpers
# ---------------------------------------------------------------------------

def _sanitize(value: str) -> str:
    """Escape characters that could break SPL string literals."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def build_spl(check_type: str, entity: str, index: str | None = None) -> str:
    """
    Return a filled-in SPL query for the given check type and entity.

    Args:
        check_type: One of the 8 recognised check types (see EVENT_TYPES).
        entity:     Username (identity checks) or hostname (endpoint checks).
        index:      Splunk index to search.  Defaults to settings.default_index
                    ("soc_swarm") when omitted.

    Returns:
        A ready-to-execute SPL string, safe to pass to splunk_run_query.

    Raises:
        ValueError: If check_type is not recognised.
    """
    template = _TEMPLATES.get(check_type)
    if template is None:
        raise ValueError(
            f"No SPL template for check type {check_type!r}. "
            f"Known types: {sorted(_TEMPLATES)}"
        )
    if index is None:
        from config import settings
        index = settings.default_index

    return template.replace(_IDX, index).replace(_ENT, _sanitize(entity))


# Exported for validation and tests.
KNOWN_CHECK_TYPES: frozenset[str] = frozenset(_TEMPLATES)
