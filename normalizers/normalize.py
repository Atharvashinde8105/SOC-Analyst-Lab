from typing import Any

from normalizers.crowdstrike import normalize_crowdstrike_alert
from normalizers.detector import detect_alert_source
from normalizers.generic import normalize_generic_alert
from normalizers.microsoft_defender import (
    normalize_microsoft_defender_alert,
)


def normalize_alert(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Detect the alert source and apply the correct normalizer."""

    detected_source = detect_alert_source(alert)

    if detected_source == "microsoft_defender":
        return normalize_microsoft_defender_alert(alert)

    if detected_source == "crowdstrike":
        return normalize_crowdstrike_alert(alert)

    normalized = normalize_generic_alert(alert)

    normalized["normalization"][
        "detected_source"
    ] = detected_source

    return normalized