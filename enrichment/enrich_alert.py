import argparse
import base64
import json
from pathlib import Path
from typing import Any


SUSPICIOUS_POWERSHELL_FLAGS = [
    "-encodedcommand",
    "-enc",
    "-windowstyle hidden",
    "-w hidden",
    "-noprofile",
    "-nop",
    "downloadstring",
    "invoke-expression",
    "iex",
]


def load_alert(file_path: Path) -> dict[str, Any]:
    """Load and validate a JSON alert file."""
    if not file_path.exists():
        raise FileNotFoundError(f"Alert file does not exist: {file_path}")

    try:
        with file_path.open("r", encoding="utf-8") as file:
            alert = json.load(file)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {file_path}: {exc}") from exc

    required_fields = [
        "alert_id",
        "alert_title",
        "severity",
        "timestamp",
        "user",
        "device",
        "process",
    ]

    missing_fields = [
        field for field in required_fields if field not in alert
    ]

    if missing_fields:
        raise ValueError(
            f"Alert is missing required fields: {', '.join(missing_fields)}"
        )

    return alert

from typing import Optional
def extract_encoded_command(command_line: str) -> Optional[str]:
    """Extract the value following PowerShell's encoded-command argument."""
    arguments = command_line.split()

    encoded_flags = {
        "-encodedcommand",
        "-enc",
        "-e",
    }

    for index, argument in enumerate(arguments):
        if argument.lower() in encoded_flags and index + 1 < len(arguments):
            return arguments[index + 1]

    return None


def decode_powershell_command(encoded_value: str) -> str:
    """
    Decode a Base64 PowerShell command.

    PowerShell commonly encodes commands using UTF-16 little-endian.
    """
    decoded_bytes = base64.b64decode(encoded_value)
    return decoded_bytes.decode("utf-16-le", errors="replace")


def find_suspicious_indicators(command_line: str) -> list[str]:
    """Identify common suspicious PowerShell patterns."""
    normalized_command = command_line.lower()

    return [
        indicator
        for indicator in SUSPICIOUS_POWERSHELL_FLAGS
        if indicator in normalized_command
    ]


def calculate_risk_score(
    alert: dict[str, Any],
    suspicious_indicators: list[str],
    decoded_command: Optional[str],
) -> tuple[int, list[str]]:
    """Calculate a simple transparent risk score."""
    score = 0
    reasons: list[str] = []

    process = alert.get("process", {})
    network = alert.get("network", {})
    device = alert.get("device", {})

    parent_process = str(process.get("parent_process", "")).lower()

    office_parent_processes = {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
    }

    if parent_process in office_parent_processes:
        score += 25
        reasons.append(
            f"Office application {process.get('parent_process')} "
            "spawned PowerShell."
        )

    if suspicious_indicators:
        score += min(len(suspicious_indicators) * 10, 30)
        reasons.append(
            "Suspicious PowerShell options detected: "
            + ", ".join(suspicious_indicators)
        )

    if decoded_command:
        decoded_lower = decoded_command.lower()

        if "downloadstring" in decoded_lower:
            score += 20
            reasons.append(
                "Decoded command attempts to download remote content."
            )

        if "http://" in decoded_lower or "https://" in decoded_lower:
            score += 10
            reasons.append(
                "Decoded command contains a remote URL."
            )

    if network.get("destination_ip"):
        score += 5
        reasons.append(
            "The process generated an outbound network connection."
        )

    if str(device.get("device_risk", "")).lower() in {"medium", "high"}:
        score += 5
        reasons.append(
            f"Device risk is currently {device.get('device_risk')}."
        )

    return min(score, 100), reasons


def classify_risk(score: int) -> str:
    """Convert a numerical risk score into a classification."""
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def enrich_alert(alert: dict[str, Any]) -> dict[str, Any]:
    """Add decoded commands, indicators, and transparent risk scoring."""
    command_line = str(
        alert.get("process", {}).get("command_line", "")
    )

    suspicious_indicators = find_suspicious_indicators(command_line)

    encoded_value = extract_encoded_command(command_line)
    decoded_command = None
    decoding_error = None

    if encoded_value:
        try:
            decoded_command = decode_powershell_command(encoded_value)
        except Exception as exc:
            decoding_error = str(exc)

    risk_score, risk_reasons = calculate_risk_score(
        alert=alert,
        suspicious_indicators=suspicious_indicators,
        decoded_command=decoded_command,
    )

    enriched_alert = alert.copy()

    enriched_alert["enrichment"] = {
        "encoded_command_present": encoded_value is not None,
        "decoded_command": decoded_command,
        "decoding_error": decoding_error,
        "suspicious_indicators": suspicious_indicators,
        "calculated_risk_score": risk_score,
        "calculated_risk_level": classify_risk(risk_score),
        "risk_reasons": risk_reasons,
        "analyst_note": (
            "The risk score supports prioritization only. "
            "A human analyst must validate the evidence."
        ),
    }

    return enriched_alert


def save_enriched_alert(
    alert: dict[str, Any],
    output_path: Path,
) -> None:
    """Save the enriched alert as formatted JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(alert, file, indent=2)


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Enrich a SOC alert stored as JSON."
    )

    parser.add_argument(
        "alert_file",
        type=Path,
        help="Path to the source alert JSON file.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("alerts/encoded_powershell_enriched.json"),
        help="Path for the enriched output file.",
    )

    return parser.parse_args()


def main() -> None:
    args = parse_arguments()

    try:
        alert = load_alert(args.alert_file)
        enriched_alert = enrich_alert(alert)
        save_enriched_alert(enriched_alert, args.output)

        enrichment = enriched_alert["enrichment"]

        print(f"Alert ID: {enriched_alert['alert_id']}")
        print(f"Title: {enriched_alert['alert_title']}")
        print(
            "Calculated risk: "
            f"{enrichment['calculated_risk_level']} "
            f"({enrichment['calculated_risk_score']}/100)"
        )
        print(
            f"Output saved to: {args.output.resolve()}"
        )

        if enrichment["decoded_command"]:
            print("\nDecoded PowerShell command:")
            print(enrichment["decoded_command"])

    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}")
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()