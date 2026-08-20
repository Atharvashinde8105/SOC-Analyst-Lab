from copy import deepcopy
from typing import Any


def normalize_crowdstrike_alert(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Normalize a CrowdStrike Falcon-style alert."""

    normalized = deepcopy(alert)

    normalized["alert_id"] = (
        alert.get("detection_id")
        or alert.get("id")
        or "UNKNOWN-CROWDSTRIKE-ALERT"
    )

    normalized["alert_title"] = (
        alert.get("detection_name")
        or alert.get("title")
        or "Unknown CrowdStrike Detection"
    )

    normalized["alert_source"] = "CrowdStrike Falcon"

    normalized["timestamp"] = (
        alert.get("event_timestamp")
        or alert.get("timestamp")
        or "Unknown"
    )

    normalized["severity"] = (
        alert.get("severity_name")
        or alert.get("severity")
        or "Unknown"
    )

    normalized["user"] = {
        "username": (
            alert.get("user_name")
            or alert.get("username")
            or "Unknown"
        ),
        "department": (
            alert.get("department")
            or "Unknown"
        ),
    }

    normalized["device"] = {
        "hostname": (
            alert.get("device_name")
            or alert.get("hostname")
            or "Unknown"
        ),
        "operating_system": (
            alert.get("platform_name")
            or alert.get("operating_system")
            or "Unknown"
        ),
        "internal_ip": (
            alert.get("local_ip")
            or alert.get("internal_ip")
            or "Unknown"
        ),
        "risk_level": (
            alert.get("device_risk")
            or "Unknown"
        ),
    }

    normalized["process"] = {
        "process_name": (
            alert.get("file_name")
            or alert.get("process_name")
            or "Unknown"
        ),
        "parent_process": (
            alert.get("parent_details", {}).get("file_name")
            or alert.get("parent_process_name")
            or "Unknown"
        ),
        "command_line": (
            alert.get("command_line")
            or "Unknown"
        ),
    }

    normalized["network"] = {
        "destination_ip": (
            alert.get("remote_ip")
            or alert.get("destination_ip")
            or "Unknown"
        ),
        "destination_port": (
            alert.get("remote_port")
            or alert.get("destination_port")
            or "Unknown"
        ),
        "url": (
            alert.get("url")
            or alert.get("remote_url")
            or "Unknown"
        ),
    }

    # Preserve authentication alerts
    authentication_context = alert.get(
        "authentication_context",
        {},
    )

    if authentication_context:
        normalized["authentication_context"] = (
            authentication_context
        )

    normalized["normalization"] = {
        "normalized": True,
        "source_format": "crowdstrike",
        "detected_source": "crowdstrike",
    }

    return normalized