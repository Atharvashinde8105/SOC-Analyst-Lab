from copy import deepcopy
from typing import Any


def normalize_generic_alert(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Convert a generic JSON alert into the platform's standard format."""

    normalized = deepcopy(alert)

    normalized.setdefault("alert_id", "UNKNOWN-ALERT")
    normalized.setdefault("alert_title", "Unknown Security Alert")
    normalized.setdefault("alert_source", "Generic JSON")
    normalized.setdefault("timestamp", "Unknown")
    normalized.setdefault("severity", "Unknown")

    normalized.setdefault("user", {})
    normalized["user"].setdefault("username", "Unknown")
    normalized["user"].setdefault("department", "Unknown")

    normalized.setdefault("device", {})
    normalized["device"].setdefault("hostname", "Unknown")
    normalized["device"].setdefault("operating_system", "Unknown")
    normalized["device"].setdefault("internal_ip", "Unknown")

    normalized.setdefault("process", {})
    normalized["process"].setdefault("process_name", "Unknown")
    normalized["process"].setdefault("parent_process", "Unknown")
    normalized["process"].setdefault("command_line", "Unknown")

    normalized.setdefault("network", {})
    normalized["network"].setdefault("destination_ip", "Unknown")
    normalized["network"].setdefault("destination_port", "Unknown")
    normalized["network"].setdefault("url", "Unknown")

    normalized["normalization"] = {
        "normalized": True,
        "source_format": "generic",
    }

    return normalized