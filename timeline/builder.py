from typing import Any


def build_timeline(
    alert: dict[str, Any],
) -> list[dict[str, str]]:
    """Build a simple chronological incident timeline."""

    events: list[dict[str, str]] = []

    timestamp = str(
        alert.get(
            "timestamp",
            "Unknown",
        )
    )

    process = alert.get("process", {})
    authentication = alert.get(
        "authentication_context",
        {},
    )
    email = alert.get(
        "email_context",
        {},
    )
    network = alert.get("network", {})
    enrichment = alert.get("enrichment", {})

    # Email / phishing events
    if email:
        events.append(
            {
                "time": timestamp,
                "event": "Phishing email detected",
                "details": (
                    f"Email from "
                    f"{email.get('sender', 'Unknown')} "
                    f"to {email.get('recipient', 'Unknown')}."
                ),
            }
        )

        if email.get("attachment_opened"):
            events.append(
                {
                    "time": timestamp,
                    "event": "Attachment opened",
                    "details": (
                        f"User opened "
                        f"{email.get('attachment_name', 'Unknown')}."
                    ),
                }
            )

        if email.get("user_clicked_link"):
            events.append(
                {
                    "time": timestamp,
                    "event": "Embedded link clicked",
                    "details": (
                        f"User accessed "
                        f"{email.get('embedded_url', 'Unknown')}."
                    ),
                }
            )

    # Authentication events
    failed_logins = authentication.get(
        "failed_logins",
        0,
    )

    successful_logins = authentication.get(
        "successful_logins",
        0,
    )

    if failed_logins > 0:
        events.append(
            {
                "time": timestamp,
                "event": "Authentication activity detected",
                "details": (
                    f"{failed_logins} "
                    f"failed login attempts observed."
                ),
            }
        )

    if successful_logins > 0:
        events.append(
            {
                "time": authentication.get(
                    "last_successful_login",
                    timestamp,
                ),
                "event": "Successful authentication",
                "details": (
                    "A successful login occurred "
                    "after repeated failures."
                ),
            }
        )

    # Process events
    if (
        process
        and process.get("process_name") not in {
            None,
            "",
            "Unknown",
        }
    ):
        parent = process.get(
            "parent_process",
            "Unknown",
        )

        process_name = process.get(
            "process_name",
            "Unknown",
        )

        events.append(
            {
                "time": timestamp,
                "event": "Process execution",
                "details": (
                    f"{parent} spawned "
                    f"{process_name}."
                ),
            }
        )

    # Decoded command
    decoded_command = enrichment.get(
        "decoded_command"
    )

    if decoded_command:
        events.append(
            {
                "time": timestamp,
                "event": "Encoded command decoded",
                "details": decoded_command,
            }
        )

    # Network event
    destination_ip = network.get(
        "destination_ip"
    )

    if (
        destination_ip
        and destination_ip != "Unknown"
    ):
        events.append(
            {
                "time": timestamp,
                "event": "Network connection observed",
                "details": (
                    f"Connection to "
                    f"{destination_ip}:"
                    f"{network.get('destination_port', 'Unknown')}."
                ),
            }
        )

    return events