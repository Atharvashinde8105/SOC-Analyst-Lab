import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml


def build_detection_context(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Return evidence used for detection generation."""

    return {
        "alert_id": alert.get("alert_id"),
        "alert_title": alert.get("alert_title"),
        "alert_source": alert.get("alert_source"),
        "severity": alert.get("severity"),
        "process": alert.get(
            "process",
            {},
        ),
        "authentication_context": alert.get(
            "authentication_context",
            {},
        ),
        "email_context": alert.get(
            "email_context",
            {},
        ),
        "network": alert.get(
            "network",
            {},
        ),
        "verified_mitre_attack": alert.get(
            "verified_mitre_attack",
            [],
        ),
        "extracted_iocs": alert.get(
            "extracted_iocs",
            {},
        ),
    }


def build_attack_tags(
    techniques: list[dict[str, Any]],
) -> list[str]:
    """Convert verified MITRE technique IDs to Sigma tags."""

    tags = []

    for technique in techniques:
        technique_id = technique.get(
            "technique_id"
        )

        if not technique_id:
            continue

        tags.append(
            f"attack.{technique_id.lower()}"
        )

    return tags


def build_sigma_id(
    alert_id: str,
) -> str:
    """Create a stable UUID for the Sigma rule."""

    return str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            (
                "soc-ai-triage:"
                f"{alert_id}:sigma"
            ),
        )
    )


def build_process_sigma_rule(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Build a process-creation Sigma rule."""

    process = alert.get(
        "process",
        {},
    )

    process_name = process.get(
        "process_name"
    )

    if not process_name:
        raise ValueError(
            "Process evidence has no process name."
        )

    selection_process = {
        "Image|endswith": (
            f"\\{process_name}"
        ),
    }

    parent_process = process.get(
        "parent_process"
    )

    if (
        parent_process
        and parent_process != "Unknown"
    ):
        selection_process[
            "ParentImage|endswith"
        ] = f"\\{parent_process}"

    detection = {
        "selection_process": (
            selection_process
        ),
    }

    command_line = str(
        process.get(
            "command_line",
            "",
        )
    ).lower()

    suspicious_flags = []

    if "-encodedcommand" in command_line:
        suspicious_flags.append(
            "-EncodedCommand"
        )

    if "-enc" in command_line:
        suspicious_flags.append(
            "-enc"
        )

    if "-windowstyle hidden" in command_line:
        suspicious_flags.append(
            "-WindowStyle Hidden"
        )

    if "-nop" in command_line:
        suspicious_flags.append(
            "-nop"
        )

    if "-noprofile" in command_line:
        suspicious_flags.append(
            "-NoProfile"
        )

    # Remove duplicates while preserving order.
    suspicious_flags = list(
        dict.fromkeys(
            suspicious_flags
        )
    )

    if suspicious_flags:
        detection[
            "selection_suspicious_flags"
        ] = {
            "CommandLine|contains": (
                suspicious_flags
            ),
        }

        detection["condition"] = (
            "selection_process and "
            "selection_suspicious_flags"
        )

    else:
        detection["condition"] = (
            "selection_process"
        )

    return detection


def build_authentication_sigma_rule(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """
    Build a basic Windows failed-authentication rule.

    Threshold/correlation logic should be implemented
    in the target SIEM.
    """

    return {
        "selection_failed_logon": {
            "EventID": 4625,
        },
        "condition": (
            "selection_failed_logon"
        ),
    }


def build_email_sigma_rule(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Build a basic email detection rule."""

    email = alert.get(
        "email_context",
        {},
    )

    selection_email = {}

    attachment = email.get(
        "attachment_name"
    )

    embedded_url = email.get(
        "embedded_url"
    )

    if attachment:
        selection_email[
            "AttachmentName|endswith"
        ] = attachment

    if embedded_url:
        selection_email[
            "Url|contains"
        ] = embedded_url

    if not selection_email:
        raise ValueError(
            "Email evidence contains no usable "
            "attachment or URL."
        )

    return {
        "selection_email": selection_email,
        "condition": "selection_email",
    }


def build_sigma_rule(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Build a deterministic Sigma rule."""

    alert_id = str(
        alert.get(
            "alert_id",
            "UNKNOWN",
        )
    )

    alert_title = str(
        alert.get(
            "alert_title",
            "Suspicious Activity",
        )
    )

    severity = str(
        alert.get(
            "severity",
            "medium",
        )
    ).lower()

    process = alert.get(
        "process",
        {},
    )

    authentication = alert.get(
        "authentication_context",
        {},
    )

    email = alert.get(
        "email_context",
        {},
    )

    techniques = alert.get(
        "verified_mitre_attack",
        [],
    )

    rule = {
        "title": alert_title,
        "id": build_sigma_id(
            alert_id
        ),
        "status": "experimental",
        "description": (
            "Detects activity associated with "
            f"the investigation: {alert_title}"
        ),
        "author": (
            "SOC AI Triage Platform"
        ),
        "date": datetime.utcnow().strftime(
            "%Y-%m-%d"
        ),
        "logsource": {},
        "detection": {},
        "falsepositives": [],
        "level": severity,
        "tags": build_attack_tags(
            techniques
        ),
    }

    process_name = process.get(
        "process_name"
    )

    if (
        process_name
        and process_name != "Unknown"
    ):
        rule["logsource"] = {
            "category": "process_creation",
            "product": "windows",
        }

        rule["detection"] = (
            build_process_sigma_rule(
                alert
            )
        )

        rule["falsepositives"] = [
            (
                "Legitimate administrative "
                "PowerShell activity"
            ),
            (
                "Approved automation or "
                "management scripts"
            ),
        ]

        return rule

    if authentication:
        rule["logsource"] = {
            "product": "windows",
            "service": "security",
        }

        rule["detection"] = (
            build_authentication_sigma_rule(
                alert
            )
        )

        rule["falsepositives"] = [
            (
                "User repeatedly entering "
                "an incorrect password"
            ),
            (
                "Misconfigured application "
                "or service account"
            ),
        ]

        return rule

    if email:
        rule["logsource"] = {
            "category": "email",
        }

        rule["detection"] = (
            build_email_sigma_rule(
                alert
            )
        )

        rule["falsepositives"] = [
            (
                "Legitimate business email "
                "with similar attachment or "
                "URL patterns"
            ),
        ]

        return rule

    raise ValueError(
        "No supported evidence type was found "
        "for Sigma generation."
    )

def build_splunk_query(
    alert: dict[str, Any],
) -> str:
    """Build a deterministic Splunk SPL query from investigation evidence."""

    process = alert.get(
        "process",
        {},
    )

    authentication = alert.get(
        "authentication_context",
        {},
    )

    email = alert.get(
        "email_context",
        {},
    )

    # Process / PowerShell detection
    process_name = process.get(
        "process_name"
    )

    if (
        process_name
        and process_name != "Unknown"
    ):
        query_parts = [
            f'process_name="{process_name}"'
        ]

        parent_process = process.get(
            "parent_process"
        )

        if (
            parent_process
            and parent_process != "Unknown"
        ):
            query_parts.append(
                f'parent_process_name="{parent_process}"'
            )

        command_line = str(
            process.get(
                "command_line",
                "",
            )
        ).lower()

        suspicious_flags = []

        if "-encodedcommand" in command_line:
            suspicious_flags.append(
                '"*EncodedCommand*"'
            )

        if "-enc" in command_line:
            suspicious_flags.append(
                '"*-enc*"'
            )

        if "-windowstyle hidden" in command_line:
            suspicious_flags.append(
                '"*WindowStyle Hidden*"'
            )

        if "-nop" in command_line:
            suspicious_flags.append(
                '"*-nop*"'
            )

        if "-noprofile" in command_line:
            suspicious_flags.append(
                '"*NoProfile*"'
            )

        base_query = " ".join(
            query_parts
        )

        if suspicious_flags:
            flag_query = " OR ".join(
                suspicious_flags
            )

            return (
                f'{base_query} '
                f'({flag_query})'
            )

        return base_query

    # Authentication / brute-force detection
    failed_logins = authentication.get(
        "failed_logins",
        0,
    )

    if failed_logins:
        source_ip = authentication.get(
            "source_ip",
            "Unknown",
        )

        protocol = authentication.get(
            "login_protocol",
            "Unknown",
        )

        return (
            'EventCode=4625 '
            f'source_ip="{source_ip}" '
            f'login_protocol="{protocol}" '
            '| stats count by user, source_ip '
            '| where count >= 5'
        )

    # Phishing / email detection
    if email:
        sender = email.get(
            "sender"
        )

        attachment = email.get(
            "attachment_name"
        )

        embedded_url = email.get(
            "embedded_url"
        )

        query_parts = []

        if sender:
            query_parts.append(
                f'sender="{sender}"'
            )

        if attachment:
            query_parts.append(
                f'attachment_name="{attachment}"'
            )

        if embedded_url:
            query_parts.append(
                f'url="{embedded_url}"'
            )

        if query_parts:
            return " ".join(
                query_parts
            )

    raise ValueError(
        "No supported evidence type was found "
        "for Splunk generation."
    )


def render_sigma_yaml(
    rule: dict[str, Any],
) -> str:
    """Render the Sigma dictionary as YAML."""

    return yaml.safe_dump(
        rule,
        sort_keys=False,
        allow_unicode=True,
    )

def build_kql_query(
    alert: dict[str, Any],
) -> str:
    """Build deterministic Microsoft Defender Advanced Hunting KQL."""

    process = alert.get(
        "process",
        {},
    )
    authentication = alert.get(
        "authentication_context",
        {},
    )
    email = alert.get(
        "email_context",
        {},
    )

    process_name = process.get(
        "process_name"
    )

    if (
        process_name
        and process_name != "Unknown"
    ):
        lines = [
            "DeviceProcessEvents",
            (
                f'| where FileName =~ '
                f'"{process_name}"'
            ),
        ]

        parent_process = process.get(
            "parent_process"
        )

        if (
            parent_process
            and parent_process != "Unknown"
        ):
            lines.append(
                (
                    "| where "
                    "InitiatingProcessFileName =~ "
                    f'"{parent_process}"'
                )
            )

        command_line = str(
            process.get(
                "command_line",
                "",
            )
        ).lower()

        suspicious_flags = []

        if "-encodedcommand" in command_line:
            suspicious_flags.append(
                "-EncodedCommand"
            )

        if "-enc" in command_line:
            suspicious_flags.append(
                "-enc"
            )

        if "-windowstyle hidden" in command_line:
            suspicious_flags.append(
                "-WindowStyle Hidden"
            )

        if "-nop" in command_line:
            suspicious_flags.append(
                "-nop"
            )

        if "-noprofile" in command_line:
            suspicious_flags.append(
                "-NoProfile"
            )

        suspicious_flags = list(
            dict.fromkeys(
                suspicious_flags
            )
        )

        if suspicious_flags:
            quoted_flags = ", ".join(
                f'"{flag}"'
                for flag in suspicious_flags
            )

            lines.append(
                (
                    "| where ProcessCommandLine "
                    f"has_any ({quoted_flags})"
                )
            )

        lines.extend(
            [
                (
                    "| project Timestamp, DeviceName, "
                    "AccountName, FileName, "
                    "InitiatingProcessFileName, "
                    "ProcessCommandLine"
                ),
                "| order by Timestamp desc",
            ]
        )

        return "\n".join(lines)

    failed_logins = authentication.get(
        "failed_logins",
        0,
    )

    if failed_logins:
        lines = [
            "DeviceLogonEvents",
            '| where ActionType == "LogonFailed"',
        ]

        source_ip = authentication.get(
            "source_ip"
        )

        if (
            source_ip
            and source_ip != "Unknown"
        ):
            lines.append(
                (
                    "| where RemoteIP == "
                    f'"{source_ip}"'
                )
            )

        username = (
            alert.get(
                "user",
                {},
            ).get(
                "username"
            )
        )

        if (
            username
            and username != "Unknown"
        ):
            lines.append(
                (
                    "| where AccountName =~ "
                    f'"{username}"'
                )
            )

        lines.extend(
            [
                (
                    "| summarize FailedAttempts=count() "
                    "by AccountName, RemoteIP, DeviceName, "
                    "bin(Timestamp, 5m)"
                ),
                "| where FailedAttempts >= 5",
                "| order by FailedAttempts desc",
            ]
        )

        return "\n".join(lines)

    if email:
        lines = [
            "EmailEvents",
        ]

        sender = email.get(
            "sender"
        )

        if (
            sender
            and sender != "Unknown"
        ):
            lines.append(
                (
                    "| where SenderFromAddress =~ "
                    f'"{sender}"'
                )
            )

        recipient = email.get(
            "recipient"
        )

        if (
            recipient
            and recipient != "Unknown"
        ):
            lines.append(
                (
                    "| where RecipientEmailAddress =~ "
                    f'"{recipient}"'
                )
            )

        subject = email.get(
            "subject"
        )

        if (
            subject
            and subject != "Unknown"
        ):
            safe_subject = str(
                subject
            ).replace(
                '"',
                '\"',
            )

            lines.append(
                (
                    "| where Subject =~ "
                    f'"{safe_subject}"'
                )
            )

        lines.extend(
            [
                (
                    "| project Timestamp, "
                    "NetworkMessageId, "
                    "SenderFromAddress, "
                    "RecipientEmailAddress, "
                    "Subject, DeliveryAction, "
                    "ThreatTypes"
                ),
                "| order by Timestamp desc",
            ]
        )

        return "\n".join(lines)

    raise ValueError(
        "No supported evidence type was found "
        "for KQL generation."
    )


def validate_sigma_rule(
    content: str,
) -> dict[str, Any]:
    """Perform basic validation of a Sigma rule."""

    result = {
        "valid": True,
        "errors": [],
        "warnings": [],
    }

    try:
        rule = yaml.safe_load(
            content
        )

    except yaml.YAMLError as error:
        result["valid"] = False

        result["errors"].append(
            f"Invalid YAML: {error}"
        )

        return result

    if not isinstance(
        rule,
        dict,
    ):
        result["valid"] = False

        result["errors"].append(
            "Sigma rule must be a YAML mapping."
        )

        return result

    required_fields = [
        "title",
        "id",
        "status",
        "description",
        "logsource",
        "detection",
        "level",
    ]

    for field in required_fields:
        if field not in rule:
            result["valid"] = False

            result["errors"].append(
                f"Missing required field: {field}"
            )

    detection = rule.get(
        "detection",
        {},
    )

    if not isinstance(
        detection,
        dict,
    ):
        result["valid"] = False

        result["errors"].append(
            "Detection section must "
            "be a mapping."
        )

    elif "condition" not in detection:
        result["valid"] = False

        result["errors"].append(
            "Detection section has "
            "no condition."
        )

    logsource = rule.get(
        "logsource",
        {},
    )

    if (
        isinstance(logsource, dict)
        and logsource.get(
            "category"
        ) == "process_creation"
    ):
        network_fields = [
            "DestinationIp",
            "DestinationPort",
            "SourceIp",
            "SourcePort",
        ]

        for field in network_fields:
            if field in content:
                result["warnings"].append(
                    f"{field} appears in a "
                    "process_creation rule. "
                    "Verify telemetry compatibility."
                )

    result["rule"] = rule
    result["yaml"] = content

    return result

def extract_code_block(
    content: str,
) -> str:
    """Extract generated query content from a fenced code block."""

    if "```" not in content:
        return content.strip()

    parts = content.split("```")

    if len(parts) < 3:
        return content.strip()

    code = parts[1].strip()

    if "\n" in code:
        first_line, remaining = code.split(
            "\n",
            1,
        )

        if first_line.lower() in {
            "kql",
            "spl",
            "splunk",
            "yaml",
        }:
            code = remaining

    return code.strip()

def validate_splunk_query(
    query: str,
) -> dict[str, Any]:
    """Perform lightweight validation of a Splunk SPL query."""

    result = {
        "valid": True,
        "errors": [],
        "warnings": [],
    }

    cleaned = query.strip()

    if not cleaned:
        result["valid"] = False
        result["errors"].append(
            "Splunk query is empty."
        )
        return result

    if "powershell.exe" in cleaned.lower():
        if (
            "process_name" not in cleaned
            and "Image" not in cleaned
            and "ProcessName" not in cleaned
        ):
            result["warnings"].append(
                "PowerShell appears in the query, but no "
                "obvious process field is referenced."
            )

    if "|" in cleaned:
        pipeline_parts = [
            part.strip()
            for part in cleaned.split("|")
        ]

        if any(
            not part
            for part in pipeline_parts
        ):
            result["valid"] = False
            result["errors"].append(
                "Splunk query contains an empty pipeline stage."
            )

    result["query"] = cleaned

    return result

def validate_kql_query(
    query: str,
) -> dict[str, Any]:
    """Perform lightweight validation of Defender Advanced Hunting KQL."""

    result = {
        "valid": True,
        "errors": [],
        "warnings": [],
    }

    cleaned = query.strip()

    if not cleaned:
        result["valid"] = False
        result["errors"].append(
            "KQL query is empty."
        )
        return result

    valid_tables = [
        "DeviceProcessEvents",
        "DeviceNetworkEvents",
        "DeviceLogonEvents",
        "EmailEvents",
        "EmailUrlInfo",
        "EmailAttachmentInfo",
    ]

    if not any(
        cleaned.startswith(table)
        for table in valid_tables
    ):
        result["warnings"].append(
            "Query does not start with a recognized "
            "Microsoft Defender Advanced Hunting table."
        )

    if "| where" not in cleaned:
        result["warnings"].append(
            "KQL query contains no where clause."
        )

    if cleaned.count("(") != cleaned.count(")"):
        result["valid"] = False
        result["errors"].append(
            "KQL query has unbalanced parentheses."
        )

    result["query"] = cleaned

    return result


def save_detection(
    content: str,
    alert_id: str,
    detection_type: str,
    output_directory: Path,
) -> Path:
    """Save generated detection content."""

    output_directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    safe_alert_id = alert_id.replace(
        "/",
        "_",
    )

    extension = {
        "sigma": ".yml",
        "splunk": ".spl",
        "kql": ".kql",
    }.get(
        detection_type,
        ".txt",
    )

    output_path = (
        output_directory
        / (
            f"{safe_alert_id}_"
            f"{detection_type}"
            f"{extension}"
        )
    )

    output_path.write_text(
        content,
        encoding="utf-8",
    )

    return output_path


def main() -> None:
    """Generate Sigma, Splunk, and KQL detections from the latest investigation."""

    alert_path = Path(
        "reports/pipeline_output/"
        "final_analysis.json"
    )

    if not alert_path.exists():
        print(
            "No analyzed alert found. "
            "Run pipeline.py first."
        )
        raise SystemExit(1)

    with alert_path.open(
        "r",
        encoding="utf-8",
    ) as file:
        alert = json.load(
            file
        )

    print("\nBUILDING SIGMA DETECTION")
    print("=" * 60)

    try:
        sigma_rule_dict = (
            build_sigma_rule(
                alert
            )
        )

        sigma_yaml = (
            render_sigma_yaml(
                sigma_rule_dict
            )
        )

    except ValueError as error:
        print(
            f"Generation failed: {error}"
        )
        raise SystemExit(1)

    validation = validate_sigma_rule(
        sigma_yaml
    )

    print("\nSIGMA VALIDATION")
    print("=" * 60)

    if not validation["valid"]:
        print("Status: FAIL")

        for error in validation[
            "errors"
        ]:
            print(
                f"- {error}"
            )

        raise SystemExit(
            "Deterministic Sigma rule "
            "failed validation."
        )

    print("Status: PASS")

    if validation["warnings"]:
        print("\nWarnings:")

        for warning in validation[
            "warnings"
        ]:
            print(
                f"- {warning}"
            )

    output_path = save_detection(
        content=sigma_yaml,
        alert_id=str(
            alert.get(
                "alert_id",
                "UNKNOWN",
            )
        ),
        detection_type="sigma",
        output_directory=Path(
            "detections/sigma"
        ),
    )

    print(
        "\nSIGMA DETECTION GENERATED"
    )
    print("=" * 60)

    print(
        sigma_yaml
    )

    print(
        "Saved to: "
        f"{output_path.resolve()}"
    )

    # -------------------------------------------------
    # SPLUNK DETECTION
    # -------------------------------------------------

    print(
        "\nBUILDING SPLUNK DETECTION"
    )
    print("=" * 60)

    try:
        splunk_query = build_splunk_query(
            alert
        )

    except ValueError as error:
        print(
            f"Splunk generation failed: {error}"
        )
        raise SystemExit(1)

    splunk_validation = validate_splunk_query(
        splunk_query
    )

    print("\nSPLUNK VALIDATION")
    print("=" * 60)

    if not splunk_validation["valid"]:
        print("Status: FAIL")

        for error in splunk_validation["errors"]:
            print(f"- {error}")

        raise SystemExit(
            "Splunk detection failed validation."
        )

    print("Status: PASS")

    for warning in splunk_validation["warnings"]:
        print(f"- Warning: {warning}")

    splunk_query = splunk_validation["query"]


    splunk_output_path = save_detection(
        content=splunk_query,
        alert_id=str(
            alert.get(
                "alert_id",
                "UNKNOWN",
            )
        ),
        detection_type="splunk",
        output_directory=Path(
            "detections/splunk"
        ),
    )

    print(
        "\nSPLUNK DETECTION GENERATED"
    )
    print("=" * 60)

    print(
        splunk_query
    )

    print(
        "Saved to: "
        f"{splunk_output_path.resolve()}"
    )

    # -------------------------------------------------
    # KQL DETECTION
    # -------------------------------------------------

    print(
        "\nBUILDING KQL DETECTION"
    )
    print("=" * 60)

    try:
        kql_query = build_kql_query(
            alert
        )

    except ValueError as error:
        print(
            f"KQL generation failed: {error}"
        )
        raise SystemExit(1)

    kql_validation = validate_kql_query(
        kql_query
    )

    print("\nKQL VALIDATION")
    print("=" * 60)

    if not kql_validation["valid"]:
        print("Status: FAIL")

        for error in kql_validation["errors"]:
            print(f"- {error}")

        raise SystemExit(
            "KQL detection failed validation."
        )

    print("Status: PASS")

    for warning in kql_validation["warnings"]:
        print(f"- Warning: {warning}")

    kql_query = kql_validation["query"]

    kql_output_path = save_detection(
        content=kql_query,
        alert_id=str(
            alert.get(
                "alert_id",
                "UNKNOWN",
            )
        ),
        detection_type="kql",
        output_directory=Path(
            "detections/kql"
        ),
    )

    print(
        "\nKQL DETECTION GENERATED"
    )
    print("=" * 60)

    print(
        kql_query
    )

    print(
        "Saved to: "
        f"{kql_output_path.resolve()}"
    )

if __name__ == "__main__":
    main()