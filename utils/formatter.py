from __future__ import annotations
from typing import Any


SEVERITY_COLORS = {
    "critical": "\033[91m",  # red
    "high":     "\033[33m",  # yellow
    "medium":   "\033[93m",  # light yellow
    "low":      "\033[94m",  # blue
    "info":     "\033[37m",  # white
}
RESET = "\033[0m"


def severity_color(severity: str, text: str) -> str:
    color = SEVERITY_COLORS.get(severity.lower(), "")
    return f"{color}{text}{RESET}"


def format_results_table(results: list[dict], max_rows: int = 10) -> str:
    if not results:
        return "(no results)"
    keys = list(results[0].keys())
    col_widths = {k: max(len(k), max(len(str(r.get(k, ""))) for r in results[:max_rows])) for k in keys}
    header = " | ".join(k.ljust(col_widths[k]) for k in keys)
    sep = "-+-".join("-" * col_widths[k] for k in keys)
    rows = [header, sep]
    for row in results[:max_rows]:
        rows.append(" | ".join(str(row.get(k, "")).ljust(col_widths[k]) for k in keys))
    if len(results) > max_rows:
        rows.append(f"... ({len(results) - max_rows} more rows)")
    return "\n".join(rows)


def truncate_results(results: dict[str, Any], max_results: int = 5) -> dict[str, Any]:
    if "results" in results and len(results["results"]) > max_results:
        return {**results, "results": results["results"][:max_results]}
    return results
