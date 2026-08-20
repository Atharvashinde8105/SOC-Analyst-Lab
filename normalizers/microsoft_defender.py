from copy import deepcopy
from typing import Any


def normalize_microsoft_defender_alert(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Normalize a Microsoft Defender alert."""

    normalized = deepcopy(alert)

    normalized.setdefault(
        "alert_id",
        alert.get("id", "UNKNOWN-DEFENDER-ALERT"),
    )

    normalized.setdefault(
        "alert_title",
        alert.get(
            "title",
            "Unknown Microsoft Defender Alert",
        ),
    )

    normalized["alert_source"] = (
        alert.get("alert_source")
        or alert.get("source")
        or "Microsoft Defender for Endpoint"
    )

    normalized.setdefault(
        "timestamp",
        alert.get(
            "createdDateTime",
            alert.get("timestamp", "Unknown"),
        ),
    )

    normalized.setdefault(
        "severity",
        alert.get("severity", "Unknown"),
    )

    normalized.setdefault("user", {})

    normalized["user"].setdefault(
        "username",
        alert.get(
            "userPrincipalName",
            alert.get("accountName", "Unknown"),
        ),
    )

    normalized["user"].setdefault(
        "department",
        alert.get("department", "Unknown"),
    )

    normalized.setdefault("device", {})

    normalized["device"].setdefault(
        "hostname",
        alert.get(
            "deviceName",
            alert.get("machineName", "Unknown"),
        ),
    )

    normalized["device"].setdefault(
        "operating_system",
        alert.get(
            "osPlatform",
            alert.get("operatingSystem", "Unknown"),
        ),
    )

    normalized["device"].setdefault(
        "internal_ip",
        alert.get(
            "localIp",
            alert.get("internalIp", "Unknown"),
        ),
    )

    normalized.setdefault("process", {})

    normalized["process"].setdefault(
        "process_name",
        alert.get(
            "fileName",
            alert.get("processName", "Unknown"),
        ),
    )

    normalized["process"].setdefault(
        "parent_process",
        alert.get(
            "parentProcessName",
            alert.get("initiatingProcessFileName", "Unknown"),
        ),
    )

    normalized["process"].setdefault(
        "command_line",
        alert.get(
            "processCommandLine",
            alert.get("commandLine", "Unknown"),
        ),
    )

    normalized.setdefault("network", {})

    normalized["network"].setdefault(
        "destination_ip",
        alert.get(
            "remoteIp",
            alert.get("destinationIp", "Unknown"),
        ),
    )

    normalized["network"].setdefault(
        "destination_port",
        alert.get(
            "remotePort",
            alert.get("destinationPort", "Unknown"),
        ),
    )

    normalized["network"].setdefault(
        "url",
        alert.get(
            "remoteUrl",
            alert.get("url", "Unknown"),
        ),
    )

    normalized["normalization"] = {
        "normalized": True,
        "source_format": "microsoft_defender",
        "detected_source": "microsoft_defender",
    }

    return normalized