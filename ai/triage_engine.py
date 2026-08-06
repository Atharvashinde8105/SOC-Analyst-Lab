import argparse
import json
from pathlib import Path
from typing import Any
def load_enriched_alert(file_path: Path) -> dict[str, Any]:
    """Load an enriched SOC alert from a JSON file."""

    if not file_path.exists():
        raise FileNotFoundError(f"Alert file not found: {file_path}")

    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)
def create_summary(alert: dict[str, Any]) -> str:
        """Create a short analyst summary based on the alert evidence."""

        process = alert.get("process", {})
        device = alert.get("device", {})
        user = alert.get("user", {})
        enrichment = alert.get("enrichment", {})

        parent_process = process.get("parent_process", "Unknown")
        process_name = process.get("process_name", "Unknown")
        hostname = device.get("hostname", "Unknown")
        username = user.get("username", "Unknown")
        decoded_command = enrichment.get("decoded_command")

        summary = (
            f"User {username} on device {hostname} executed "
            f"{process_name}, which was launched by {parent_process}."
        )

        if decoded_command:
            summary += (
                " The PowerShell command was encoded and, after decoding, "
                "was found to download and execute remote content."
            )

        return summary
def collect_evidence(alert: dict[str, Any]) -> list[str]:
    """Collect the important evidence from the alert."""

    evidence = []

    process = alert.get("process", {})
    network = alert.get("network", {})
    enrichment = alert.get("enrichment", {})

    parent_process = str(process.get("parent_process", "")).lower()
    command_line = str(process.get("command_line", "")).lower()

    if parent_process == "winword.exe":
        evidence.append("Microsoft Word launched PowerShell.")

    if "-encodedcommand" in command_line:
        evidence.append("PowerShell used an encoded command.")

    if "-windowstyle hidden" in command_line:
        evidence.append("PowerShell attempted to run in a hidden window.")

    if enrichment.get("decoded_command"):
        evidence.append("The encoded PowerShell command was successfully decoded.")

    if network.get("destination_ip"):
        evidence.append(
            f"PowerShell connected to {network.get('destination_ip')}:"
            f"{network.get('destination_port')}."
        )

    return evidence
def map_mitre_techniques(alert: dict[str, Any]) -> list[dict[str, str]]:
    """Map observed behavior to relevant MITRE ATT&CK techniques."""

    techniques = []

    process = alert.get("process", {})
    enrichment = alert.get("enrichment", {})

    command_line = str(process.get("command_line", "")).lower()
    decoded_command = str(enrichment.get("decoded_command", "")).lower()

    if "powershell" in command_line:
        techniques.append(
            {
                "technique_id": "T1059.001",
                "technique_name": "PowerShell",
            }
        )

    if "downloadstring" in decoded_command:
        techniques.append(
            {
                "technique_id": "T1105",
                "technique_name": "Ingress Tool Transfer",
            }
        )

    return techniques
def recommend_actions(alert: dict[str, Any]) -> list[str]:
    """Recommend initial containment and investigation actions."""

    hostname = alert.get("device", {}).get("hostname", "affected device")
    destination_ip = alert.get("network", {}).get("destination_ip", "unknown IP")
    username = alert.get("user", {}).get("username", "affected user")

    return [
        f"Isolate {hostname} from the network.",
        f"Block destination IP {destination_ip} after validation.",
        "Collect PowerShell, Sysmon, Defender, and network logs.",
        "Check whether the downloaded script executed successfully.",
        f"Review recent authentication activity for user {username}.",
        "Search the environment for similar PowerShell commands.",
    ]
def build_investigation(alert: dict[str, Any]) -> dict[str, Any]:
    """Build a structured SOC investigation result."""

    enrichment = alert.get("enrichment", {})

    return {
        "alert_id": alert.get("alert_id"),
        "alert_title": alert.get("alert_title"),
        "severity": enrichment.get("calculated_risk_level", "Unknown"),
        "risk_score": enrichment.get("calculated_risk_score", 0),
        "summary": create_summary(alert),
        "evidence": collect_evidence(alert),
        "mitre_attack": map_mitre_techniques(alert),
        "recommended_actions": recommend_actions(alert),
        "analyst_assessment": (
            "This activity is highly suspicious and should be escalated "
            "for immediate investigation. Additional endpoint and network "
            "evidence is required to confirm compromise."
        ),
    }
def print_investigation(investigation: dict[str, Any]) -> None:
    """Print the investigation in a readable format."""

    print("=" * 60)
    print("SOC INVESTIGATION REPORT")
    print("=" * 60)

    print(f"\nAlert ID: {investigation['alert_id']}")
    print(f"Alert: {investigation['alert_title']}")
    print(
        f"Severity: {investigation['severity']} "
        f"({investigation['risk_score']}/100)"
    )

    print("\nSUMMARY")
    print("-" * 60)
    print(investigation["summary"])

    print("\nOBSERVED EVIDENCE")
    print("-" * 60)

    for item in investigation["evidence"]:
        print(f"- {item}")

    print("\nMITRE ATT&CK")
    print("-" * 60)

    for technique in investigation["mitre_attack"]:
        print(
            f"- {technique['technique_id']}: "
            f"{technique['technique_name']}"
        )

    print("\nRECOMMENDED ACTIONS")
    print("-" * 60)

    for number, action in enumerate(
        investigation["recommended_actions"],
        start=1,
    ):
        print(f"{number}. {action}")

    print("\nANALYST ASSESSMENT")
    print("-" * 60)
    print(investigation["analyst_assessment"])
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a SOC investigation from an enriched alert."
    )

    parser.add_argument(
        "alert_file",
        type=Path,
        help="Path to the enriched alert JSON file.",
    )

    args = parser.parse_args()

    try:
        alert = load_enriched_alert(args.alert_file)
        investigation = build_investigation(alert)
        print_investigation(investigation)

    except (FileNotFoundError, json.JSONDecodeError) as error:
        print(f"Error: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()