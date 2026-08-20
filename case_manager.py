from pathlib import Path
from datetime import datetime
import json
import uuid
from typing import Optional


CASES_DIR = Path("cases")
CASES_DIR.mkdir(exist_ok=True)


def current_utc_timestamp() -> str:
    """Return the current UTC timestamp."""

    return datetime.utcnow().isoformat(
        timespec="seconds"
    ) + "Z"


def create_case(alert: dict) -> dict:
    """Create a new investigation case."""

    now = current_utc_timestamp()

    case = {
        "case_id": f"CASE-{uuid.uuid4().hex[:8].upper()}",
        "status": "Open",
        "priority": "P1",
        "assigned_to": "SOC Analyst",
        "created": now,
        "last_updated": now,
        "alert_id": alert.get(
            "alert_id",
            "Unknown",
        ),
        "alert_title": alert.get(
            "alert_title",
            "Unknown",
        ),
        "severity": alert.get(
            "severity",
            "Unknown",
        ),
        "notes": [],
    }

    return case


def save_case(case: dict) -> None:
    """Save a case to disk."""

    file_path = (
        CASES_DIR
        / f"{case['case_id']}.json"
    )

    with file_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            case,
            file,
            indent=4,
        )


def load_case(
    case_id: str,
) -> Optional[dict]:
    """Load a case using its case ID."""

    file_path = (
        CASES_DIR
        / f"{case_id}.json"
    )

    if not file_path.exists():
        return None

    with file_path.open(
        "r",
        encoding="utf-8",
    ) as file:
        return json.load(file)


def list_cases() -> list[dict]:
    """Load all saved investigation cases."""

    cases: list[dict] = []

    for file_path in CASES_DIR.glob(
        "CASE-*.json"
    ):
        try:
            with file_path.open(
                "r",
                encoding="utf-8",
            ) as file:
                case = json.load(file)

            cases.append(case)

        except (
            json.JSONDecodeError,
            OSError,
        ):
            continue

    cases.sort(
        key=lambda case: case.get(
            "last_updated",
            "",
        ),
        reverse=True,
    )

    return cases


def find_case_by_alert_id(
    alert_id: str,
) -> Optional[dict]:
    """Find an existing case for a specific alert."""

    if not alert_id:
        return None

    for case in list_cases():
        if case.get("alert_id") == alert_id:
            return case

    return None


def get_or_create_case(
    alert: dict,
) -> tuple[dict, bool]:
    """
    Load the existing case for an alert or create one.

    Returns:
        case:
            The existing or newly created case.

        created:
            True if a new case was created.
            False if an existing case was loaded.
    """

    alert_id = alert.get(
        "alert_id",
        "Unknown",
    )

    existing_case = find_case_by_alert_id(
        alert_id
    )

    if existing_case:
        return existing_case, False

    case = create_case(alert)
    save_case(case)

    return case, True