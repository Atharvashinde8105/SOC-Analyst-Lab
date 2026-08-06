import argparse
import json
from pathlib import Path
from typing import Any
def load_alert(file_path: Path) -> dict[str, Any]:
    """Load an enriched SOC alert from JSON."""

    if not file_path.exists():
        raise FileNotFoundError(f"Alert file not found: {file_path}")

    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)
def build_system_instructions() -> str:
    """Create strict instructions for the AI security analyst."""

    return (
        "You are assisting a SOC analyst with alert triage. "
        "Use only the evidence provided in this prompt. "
        "Do not invent or modify technical indicators. "
        "Copy all IP addresses, URLs, filenames, usernames, hostnames, "
        "commands, and ports exactly as supplied. "
        "Do not generate MITRE ATT&CK IDs because those are produced "
        "by a separate deterministic mapping engine. "
        "Clearly separate observed facts from hypotheses. "
        "Use clear and professional language."
    )
def build_alert_context(alert: dict[str, Any]) -> str:
    """Convert important alert fields into readable context."""

    user = alert.get("user", {})
    device = alert.get("device", {})
    process = alert.get("process", {})
    network = alert.get("network", {})
    enrichment = alert.get("enrichment", {})

    return f"""
ALERT DETAILS

Alert ID: {alert.get("alert_id", "Unknown")}
Title: {alert.get("alert_title", "Unknown")}
Original Severity: {alert.get("severity", "Unknown")}
Timestamp: {alert.get("timestamp", "Unknown")}

USER AND DEVICE

Username: {user.get("username", "Unknown")}
Department: {user.get("department", "Unknown")}
Hostname: {device.get("hostname", "Unknown")}
Operating System: {device.get("operating_system", "Unknown")}
Internal IP: {device.get("internal_ip", "Unknown")}

PROCESS EVIDENCE

Parent Process: {process.get("parent_process", "Unknown")}
Process: {process.get("process_name", "Unknown")}
Command Line: {process.get("command_line", "Unknown")}
Decoded Command: {enrichment.get("decoded_command", "Not available")}

NETWORK EVIDENCE

Destination IP: {network.get("destination_ip", "Unknown")}
Destination Port: {network.get("destination_port", "Unknown")}
URL: {network.get("url", "Unknown")}

ENRICHMENT RESULTS

Risk Score: {enrichment.get("calculated_risk_score", "Unknown")}
Risk Level: {enrichment.get("calculated_risk_level", "Unknown")}
Suspicious Indicators: {enrichment.get("suspicious_indicators", [])}
Risk Reasons: {enrichment.get("risk_reasons", [])}
""".strip()
def build_output_requirements() -> str:
    """Define the analysis sections that the AI should return."""

    return """
Provide the response using exactly these sections:

1. Investigation Summary
2. Observed Facts
3. Likely Attack Hypothesis
4. Alternative Benign Explanation
5. Confidence Level
6. Missing Evidence
7. Recommended Investigation Actions
8. Recommended Containment Actions
9. Detection Improvement Idea

Strict requirements:

- Do not create a MITRE ATT&CK section.
- Do not mention or generate any MITRE ATT&CK technique IDs.
- MITRE ATT&CK mappings are handled separately by a deterministic rule engine.
- Copy technical evidence exactly as supplied.
- Do not modify IP addresses, URLs, filenames, usernames, or hostnames.
- Keep observed facts separate from hypotheses.
- State when evidence is insufficient.
- Do not claim that compromise is confirmed unless the supplied evidence proves it.
""".strip()
def build_prompt(alert: dict[str, Any]) -> str:
    """Build the complete AI triage prompt."""

    instructions = build_system_instructions()
    alert_context = build_alert_context(alert)
    output_requirements = build_output_requirements()

    return (
        f"{instructions}\n\n"
        f"{alert_context}\n\n"
        f"{output_requirements}"
    )
def save_prompt(prompt: str, output_path: Path) -> None:
    """Save the generated prompt to a text file."""

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        file.write(prompt)
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build an AI triage prompt from an enriched SOC alert."
    )

    parser.add_argument(
        "alert_file",
        type=Path,
        help="Path to the enriched alert JSON file.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports/ai_triage_prompt.txt"),
        help="Path where the generated prompt will be saved.",
    )

    args = parser.parse_args()

    try:
        alert = load_alert(args.alert_file)
        prompt = build_prompt(alert)
        save_prompt(prompt, args.output)

        print("AI triage prompt generated successfully.")
        print(f"Saved to: {args.output.resolve()}")

    except (FileNotFoundError, json.JSONDecodeError) as error:
        print(f"Error: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()