import argparse
import json
from pathlib import Path
from typing import Any


def load_json(file_path: Path) -> Any:
    """Load data from a JSON file."""

    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)
def get_nested_value(data: dict[str, Any], field_path: str) -> Any:
    """Read a nested JSON value using a path like process.command_line."""

    current_value: Any = data

    for key in field_path.split("."):
        if not isinstance(current_value, dict):
            return None

        current_value = current_value.get(key)

        if current_value is None:
            return None

    return current_value
def rule_matches(alert: dict[str, Any], rule: dict[str, Any]) -> bool:
    """Check whether one MITRE rule matches the alert."""

    value = get_nested_value(alert, rule["field"])

    if value is None:
        return False

    value_text = str(value).lower()
    pattern = str(rule["pattern"]).lower()
    match_type = rule.get("match_type", "contains")

    if match_type == "contains":
        return pattern in value_text

    if match_type == "equals":
        return value_text == pattern

    if match_type == "greater_than":
        try:
            return float(value) > float(rule["pattern"])
        except (TypeError, ValueError):
            return False

    return False
def map_techniques(
    alert: dict[str, Any],
    rules: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Map verified MITRE techniques using deterministic rules."""

    matched_techniques: list[dict[str, str]] = []
    seen_technique_ids: set[str] = set()

    for rule in rules:
        if not rule_matches(alert, rule):
            continue

        technique_id = rule["technique_id"]

        if technique_id in seen_technique_ids:
            continue

        matched_techniques.append(
            {
                "technique_id": technique_id,
                "technique_name": rule["technique_name"],
                "reason": rule["reason"],
                "matched_rule": rule["rule_id"],
            }
        )

        seen_technique_ids.add(technique_id)

    return matched_techniques
def save_results(
    alert: dict[str, Any],
    techniques: list[dict[str, str]],
    output_path: Path,
) -> None:
    """Save the alert together with verified MITRE mappings."""

    result = alert.copy()
    result["verified_mitre_attack"] = techniques

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=2)
def print_results(techniques: list[dict[str, str]]) -> None:
    """Print verified MITRE mappings."""

    print("=" * 60)
    print("VERIFIED MITRE ATT&CK MAPPINGS")
    print("=" * 60)

    if not techniques:
        print("No MITRE techniques matched the current rules.")
        return

    for technique in techniques:
        print(
            f"\n{technique['technique_id']} — "
            f"{technique['technique_name']}"
        )
        print(f"Reason: {technique['reason']}")
        print(f"Matched rule: {technique['matched_rule']}")
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Map an enriched SOC alert to verified MITRE techniques."
    )

    parser.add_argument(
        "alert_file",
        type=Path,
        help="Path to the enriched alert JSON file.",
    )

    parser.add_argument(
        "--rules",
        type=Path,
        default=Path("mitre/rules.json"),
        help="Path to the MITRE rules file.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path for the mapped alert output.",
    )

    args = parser.parse_args()
    if args.output is None:
        args.output = (
            args.alert_file.parent
            /  f"{args.alert_file.stem}_mapped.json"
    )

    try:
        alert = load_json(args.alert_file)
        rules = load_json(args.rules)

        techniques = map_techniques(alert, rules)

        save_results(
            alert=alert,
            techniques=techniques,
            output_path=args.output,
        )

        print_results(techniques)
        print(f"\nSaved to: {args.output.resolve()}")

    except (FileNotFoundError, json.JSONDecodeError, KeyError) as error:
        print(f"Error: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()