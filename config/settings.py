from __future__ import annotations
import os
from dataclasses import dataclass


@dataclass
class Settings:
    # Splunk MCP connection
    splunk_mcp_host: str = "localhost"
    splunk_mcp_port: int = 8765

    # Splunk search defaults
    default_earliest: str = "0"
    default_latest: str = "now"
    default_index: str = "soc_swarm"

    # Risk score thresholds
    max_findings_per_agent: int = 10
    risk_score_threshold_critical: int = 80
    risk_score_threshold_high: int = 60

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            splunk_mcp_host=os.getenv("SPLUNK_MCP_HOST", "localhost"),
            splunk_mcp_port=int(os.getenv("SPLUNK_MCP_PORT", "8765")),
            default_earliest=os.getenv("SPLUNK_EARLIEST", "0"),
            default_latest=os.getenv("SPLUNK_LATEST", "now"),
            default_index=os.getenv("SPLUNK_INDEX", "soc_swarm"),
        )


settings = Settings.from_env()
