from typing import Any


def build_response_recommendations(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """
    Build analyst-reviewed incident response recommendations
    from deterministic investigation evidence.
    """

    recommendations = {
        "immediate_actions": [],
        "investigation_actions": [],
        "containment_actions": [],
        "eradication_actions": [],
        "recovery_actions": [],
        "analyst_review_required": True,
    }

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

    network = alert.get(
        "network",
        {},
    )

    iocs = alert.get(
        "extracted_iocs",
        {},
    )

    # -------------------------------------------------
    # PROCESS / POWERSHELL
    # -------------------------------------------------

    process_name = str(
        process.get(
            "process_name",
            ""
        )
    ).lower()

    if process_name == "powershell.exe":
        recommendations[
            "immediate_actions"
        ].extend(
            [
                "Review the PowerShell command line and decoded content.",
                "Validate whether the parent process is expected for this endpoint.",
            ]
        )

        recommendations[
            "investigation_actions"
        ].extend(
            [
                "Review nearby process creation events on the affected host.",
                "Search for the same PowerShell behavior across other endpoints.",
                "Review outbound network connections associated with the process.",
            ]
        )

        recommendations[
            "containment_actions"
        ].extend(
            [
                "Consider isolating the endpoint if malicious execution is confirmed.",
                "Consider blocking confirmed malicious indicators at relevant security controls.",
            ]
        )

        recommendations[
            "eradication_actions"
        ].extend(
            [
                "Remove confirmed malicious scripts or payloads.",
                "Terminate confirmed malicious persistence or execution mechanisms.",
            ]
        )

        recommendations[
            "recovery_actions"
        ].extend(
            [
                "Run endpoint security scans after remediation.",
                "Monitor the endpoint for recurrence of the same behavior.",
            ]
        )

    # -------------------------------------------------
    # BRUTE FORCE / AUTHENTICATION
    # -------------------------------------------------

    failed_logins = authentication.get(
        "failed_logins",
        0,
    )

    if failed_logins:
        recommendations[
            "immediate_actions"
        ].extend(
            [
                "Review the failed authentication pattern and affected account.",
                "Confirm whether the source of the login attempts is expected.",
            ]
        )

        recommendations[
            "investigation_actions"
        ].extend(
            [
                "Review successful logins occurring near the failed attempts.",
                "Check whether the same source attempted authentication against other accounts.",
                "Review the affected account for anomalous activity after the event.",
            ]
        )

        recommendations[
            "containment_actions"
        ].extend(
            [
                "Consider temporarily restricting the source if activity is confirmed malicious.",
                "Consider resetting the affected account credentials if compromise is suspected.",
            ]
        )

        recommendations[
            "eradication_actions"
        ].extend(
            [
                "Remove unauthorized sessions if account compromise is confirmed.",
                "Correct misconfigured services if the failed attempts are benign.",
            ]
        )

        recommendations[
            "recovery_actions"
        ].extend(
            [
                "Monitor the account for additional failed or unusual logins.",
                "Verify MFA and account security controls are functioning as expected.",
            ]
        )

    # -------------------------------------------------
    # PHISHING / EMAIL
    # -------------------------------------------------

    if email:
        recommendations[
            "immediate_actions"
        ].extend(
            [
                "Review the sender, subject, attachment, and embedded links.",
                "Preserve the original email and relevant headers for investigation.",
            ]
        )

        recommendations[
            "investigation_actions"
        ].extend(
            [
                "Determine whether other recipients received the same message.",
                "Review attachment and URL reputation using available security tools.",
                "Review endpoint and identity activity after the recipient interaction.",
            ]
        )

        recommendations[
            "containment_actions"
        ].extend(
            [
                "Consider quarantining matching phishing messages across the environment.",
                "Consider blocking confirmed malicious URLs, domains, or attachments.",
                "Consider resetting credentials if credential theft is suspected.",
            ]
        )

        recommendations[
            "eradication_actions"
        ].extend(
            [
                "Remove malicious email artifacts from affected mailboxes.",
                "Remove confirmed malicious payloads delivered by the phishing message.",
            ]
        )

        recommendations[
            "recovery_actions"
        ].extend(
            [
                "Monitor affected accounts and endpoints for follow-on activity.",
                "Confirm email security controls are updated to detect similar messages.",
            ]
        )

    # -------------------------------------------------
    # GENERAL NETWORK / IOC GUIDANCE
    # -------------------------------------------------

    destination_ip = network.get(
        "destination_ip"
    )

    if (
        destination_ip
        and destination_ip != "Unknown"
    ):
        recommendations[
            "investigation_actions"
        ].append(
            "Review the destination IP and related network activity in available telemetry."
        )

    urls = iocs.get(
        "urls",
        [],
    )

    if urls:
        recommendations[
            "investigation_actions"
        ].append(
            "Review extracted URLs against threat intelligence and proxy or web telemetry."
        )

    # Remove duplicates while preserving order.
    for section, values in recommendations.items():
        if isinstance(
            values,
            list,
        ):
            recommendations[
                section
            ] = list(
                dict.fromkeys(
                    values
                )
            )

    return recommendations