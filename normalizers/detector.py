from typing import Any


def detect_alert_source(alert: dict[str, Any]) -> str:
    """Identify the likely security product that created the alert."""

    source = str(alert.get("alert_source", "")).lower()

    if "microsoft defender" in source:
        return "microsoft_defender"

    if "crowdstrike" in source or "falcon" in source:
        return "crowdstrike"

    if "splunk" in source:
        return "splunk"

    if "sentinel" in source:
        return "microsoft_sentinel"

    if "wazuh" in source:
        return "wazuh"

    if "elastic" in source:
        return "elastic"

    # Detect CrowdStrike-style fields even when alert_source is missing.
    crowdstrike_fields = {
        "detection_id",
        "detection_name",
        "device_name",
        "severity_name",
        "event_timestamp",
    }

    if len(crowdstrike_fields.intersection(alert.keys())) >= 3:
        return "crowdstrike"

    # Detect Defender-style fields even when alert_source is missing.
    defender_fields = {
        "createdDateTime",
        "deviceName",
        "processCommandLine",
        "remoteIp",
    }

    if len(defender_fields.intersection(alert.keys())) >= 3:
        return "microsoft_defender"

    return "generic"