import argparse
import base64
import json
from pathlib import Path
from typing import Any, Optional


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
        raise FileNotFoundError(
            f"Alert file does not exist: {file_path}"
        )

    try:
        with file_path.open("r", encoding="utf-8") as file:
            alert = json.load(file)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON in {file_path}: {exc}"
        ) from exc

    required_fields = [
        "alert_id",
        "alert_title",
        "severity",
        "timestamp",
        "user",
        "device",
    ]

    missing_fields = [
        field
        for field in required_fields
        if field not in alert
    ]

    # Support different alert categories.
    # A process-based alert has "process".
    # An authentication alert has "authentication_context".
    if (
        "process" not in alert
        and "authentication_context" not in alert
        and "email_context" not in alert
    ):
        missing_fields.append(
        "process/authentication_context/email_context"
    )

    if missing_fields:
        raise ValueError(
            "Alert is missing required fields: "
            f"{', '.join(missing_fields)}"
        )

    return alert


def extract_encoded_command(
    command_line: str,
) -> Optional[str]:
    """Extract the value following PowerShell's encoded-command argument."""

    arguments = command_line.split()

    encoded_flags = {
        "-encodedcommand",
        "-enc",
        "-e",
    }

    for index, argument in enumerate(arguments):
        if (
            argument.lower() in encoded_flags
            and index + 1 < len(arguments)
        ):
            return arguments[index + 1]

    return None


def decode_powershell_command(encoded_value: str) -> str:
    """Decode a Base64 PowerShell command encoded as UTF-16LE."""

    decoded_bytes = base64.b64decode(encoded_value)

    return decoded_bytes.decode(
        "utf-16-le",
        errors="replace",
    )


def find_suspicious_indicators(
    command_line: str,
) -> list[str]:
    """Identify common suspicious PowerShell patterns."""

    normalized_command = command_line.lower()

    return [
        indicator
        for indicator in SUSPICIOUS_POWERSHELL_FLAGS
        if indicator in normalized_command
    ]


def calculate_authentication_risk(
    alert: dict[str, Any],
) -> tuple[int, list[str]]:
    """Calculate risk from suspicious authentication activity."""

    score = 0
    reasons: list[str] = []

    authentication = alert.get(
        "authentication_context",
        {},
    )
    network = alert.get("network", {})
    device = alert.get("device", {})

    if not authentication:
        return 0, []

    failed_logins = authentication.get(
        "failed_logins",
        0,
    )
    successful_logins = authentication.get(
        "successful_logins",
        0,
    )

    login_protocol = str(
        authentication.get(
            "login_protocol",
            "",
        )
    ).lower()

    time_window = authentication.get(
        "time_window_minutes",
        0,
    )

    account_locked = authentication.get(
        "account_locked",
        False,
    )

    if failed_logins >= 20:
        score += 20
        reasons.append(
            f"{failed_logins} failed login attempts were observed."
        )

    if failed_logins >= 50:
        score += 20
        reasons.append(
            "The failed-login volume is consistent with "
            "aggressive password guessing."
        )

    if (
        failed_logins >= 20
        and time_window
        and time_window <= 15
    ):
        score += 15
        reasons.append(
            f"The failed logins occurred within only "
            f"{time_window} minutes."
        )

    if login_protocol == "rdp":
        score += 10
        reasons.append(
            "The authentication attempts targeted "
            "Remote Desktop Protocol."
        )

    if (
        failed_logins >= 20
        and successful_logins > 0
    ):
        score += 25
        reasons.append(
            "A successful login occurred after repeated "
            "authentication failures."
        )

    source_ip = (
        authentication.get("source_ip")
        or network.get("source_ip")
    )

    if source_ip:
        score += 5
        reasons.append(
            f"Authentication attempts originated from "
            f"source IP {source_ip}."
        )

    if str(
        device.get(
            "device_risk",
            "",
        )
    ).lower() in {
        "medium",
        "high",
    }:
        score += 5
        reasons.append(
            f"Device risk is currently "
            f"{device.get('device_risk')}."
        )

    if account_locked:
        score += 5
        reasons.append(
            "The targeted account was locked due to "
            "repeated authentication failures."
        )

    return min(score, 100), reasons
def calculate_email_risk(
    alert: dict[str, Any],
) -> tuple[int, list[str]]:
    """Calculate risk from suspicious email activity."""

    score = 0
    reasons: list[str] = []

    email = alert.get("email_context", {})

    if not email:
        return 0, []

    if str(email.get("spf_result", "")).lower() == "fail":
        score += 15
        reasons.append("SPF validation failed.")

    if str(email.get("dkim_result", "")).lower() == "fail":
        score += 15
        reasons.append("DKIM validation failed.")

    if str(email.get("dmarc_result", "")).lower() == "fail":
        score += 15
        reasons.append("DMARC validation failed.")

    attachment_name = str(
        email.get("attachment_name", "")
    ).lower()

    if attachment_name.endswith(
        (".zip", ".exe", ".js", ".vbs", ".iso", ".img")
    ):
        score += 20
        reasons.append(
            f"Suspicious attachment observed: {attachment_name}."
        )

    if email.get("embedded_url"):
        score += 10
        reasons.append(
            "The email contained an embedded URL."
        )

    if email.get("user_clicked_link"):
        score += 15
        reasons.append(
            "The recipient clicked the embedded link."
        )

    if email.get("attachment_opened"):
        score += 20
        reasons.append(
            "The recipient opened the attachment."
        )

    return min(score, 100), reasons


def calculate_risk_score(
    alert: dict[str, Any],
    suspicious_indicators: list[str],
    decoded_command: Optional[str],
) -> tuple[int, list[str]]:
    """Calculate a transparent risk score across supported alert types."""

    score = 0
    reasons: list[str] = []

    process = alert.get("process", {})
    network = alert.get("network", {})
    device = alert.get("device", {})

    # Process / PowerShell risk scoring.
    if process:
        parent_process = str(
            process.get(
                "parent_process",
                "",
            )
        ).lower()

        office_parent_processes = {
            "winword.exe",
            "excel.exe",
            "powerpnt.exe",
            "outlook.exe",
        }

        if parent_process in office_parent_processes:
            score += 25
            reasons.append(
                f"Office application "
                f"{process.get('parent_process')} "
                "spawned PowerShell."
            )

        if suspicious_indicators:
            score += min(
                len(suspicious_indicators) * 10,
                30,
            )
            reasons.append(
                "Suspicious PowerShell options detected: "
                + ", ".join(suspicious_indicators)
            )

        if decoded_command:
            decoded_lower = decoded_command.lower()

            if "downloadstring" in decoded_lower:
                score += 20
                reasons.append(
                    "Decoded command attempts to "
                    "download remote content."
                )

            if (
                "http://" in decoded_lower
                or "https://" in decoded_lower
            ):
                score += 10
                reasons.append(
                    "Decoded command contains a remote URL."
                )

        if network.get("destination_ip"):
            score += 5
            reasons.append(
                "The process generated an outbound "
                "network connection."
            )

        if str(
            device.get(
                "device_risk",
                "",
            )
        ).lower() in {
            "medium",
            "high",
        }:
            score += 5
            reasons.append(
                f"Device risk is currently "
                f"{device.get('device_risk')}."
            )

    # Authentication risk scoring.
    authentication_score, authentication_reasons = (
        calculate_authentication_risk(alert)
    )

    score += authentication_score
    reasons.extend(authentication_reasons)

    email_score, email_reasons = (
        calculate_email_risk(alert)
    )

    score += email_score
    reasons.extend(email_reasons)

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


def enrich_alert(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Add decoded commands, indicators, and transparent risk scoring."""

    command_line = str(
        alert.get(
            "process",
            {},
        ).get(
            "command_line",
            "",
        )
    )

    suspicious_indicators = find_suspicious_indicators(
        command_line
    )

    encoded_value = extract_encoded_command(
        command_line
    )

    decoded_command = None
    decoding_error = None

    if encoded_value:
        try:
            decoded_command = decode_powershell_command(
                encoded_value
            )
        except Exception as exc:
            decoding_error = str(exc)

    risk_score, risk_reasons = calculate_risk_score(
        alert=alert,
        suspicious_indicators=suspicious_indicators,
        decoded_command=decoded_command,
    )

    enriched_alert = alert.copy()

    enriched_alert["enrichment"] = {
        "encoded_command_present": (
            encoded_value is not None
        ),
        "decoded_command": decoded_command,
        "decoding_error": decoding_error,
        "suspicious_indicators": suspicious_indicators,
        "calculated_risk_score": risk_score,
        "calculated_risk_level": classify_risk(
            risk_score
        ),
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

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            alert,
            file,
            indent=2,
        )


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""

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
        default=None,
        help=(
            "Optional output path. If omitted, an "
            "_enriched.json file is created beside the input."
        ),
    )

    return parser.parse_args()


def main() -> None:
    """Run enrichment from the command line."""

    args = parse_arguments()

    output_path = args.output

    if output_path is None:
        output_path = (
            args.alert_file.parent
            / f"{args.alert_file.stem}_enriched.json"
        )

    try:
        alert = load_alert(
            args.alert_file
        )

        enriched_alert = enrich_alert(
            alert
        )

        save_enriched_alert(
            enriched_alert,
            output_path,
        )

        enrichment = enriched_alert[
            "enrichment"
        ]

        print(
            f"Alert ID: "
            f"{enriched_alert['alert_id']}"
        )

        print(
            f"Title: "
            f"{enriched_alert['alert_title']}"
        )

        print(
            "Calculated risk: "
            f"{enrichment['calculated_risk_level']} "
            f"({enrichment['calculated_risk_score']}/100)"
        )

        print(
            f"Output saved to: "
            f"{output_path.resolve()}"
        )

        if enrichment["decoded_command"]:
            print(
                "\nDecoded PowerShell command:"
            )
            print(
                enrichment["decoded_command"]
            )

    except (
        FileNotFoundError,
        ValueError,
    ) as exc:
        print(
            f"Error: {exc}"
        )
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()