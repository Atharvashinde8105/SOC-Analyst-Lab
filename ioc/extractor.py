import argparse
import json
import re
from pathlib import Path
from typing import Any

from ioc.patterns import (
    DOMAIN_PATTERN,
    FILENAME_PATTERN,
    IPV4_PATTERN,
    URL_PATTERN,
)
def load_alert(file_path: Path) -> dict[str, Any]:
    """Load an alert from a JSON file."""

    if not file_path.exists():
        raise FileNotFoundError(f"Alert file not found: {file_path}")

    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)
def flatten_json(data: Any) -> str:
    """Convert nested JSON values into one searchable text block."""

    values = []

    if isinstance(data, dict):
        for value in data.values():
            values.append(flatten_json(value))

    elif isinstance(data, list):
        for item in data:
            values.append(flatten_json(item))

    elif data is not None:
        values.append(str(data))

    return " ".join(values)
def unique_sorted(values: list[str]) -> list[str]:
    """Remove duplicates and return sorted values."""

    return sorted(set(values))
def filter_domains(
    domains: list[str],
    filenames: list[str],
) -> list[str]:
    """Remove values that look like filenames or non-domain class names."""

    filename_values = {
        filename.lower()
        for filename in filenames
    }

    blocked_suffixes = {
        ".exe",
        ".dll",
        ".ps1",
        ".bat",
        ".cmd",
        ".js",
        ".vbs",
        ".zip",
        ".rar",
        ".txt",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".pdf",
    }

    valid_domains = []

    for domain in domains:
        normalized = domain.lower()

        if normalized in filename_values:
            continue

        if any(normalized.endswith(suffix) for suffix in blocked_suffixes):
            continue

        # Reject values such as Net.WebClient that resemble class names.
        if any(character.isupper() for character in domain):
            continue

        valid_domains.append(domain)

    return unique_sorted(valid_domains)
def extract_iocs(alert: dict[str, Any]) -> dict[str, list[str]]:
    """Extract common indicators of compromise from an alert."""

    searchable_text = flatten_json(alert)

    ipv4_addresses = re.findall(
        IPV4_PATTERN,
        searchable_text,
        flags=re.IGNORECASE,
    )

    urls = re.findall(
        URL_PATTERN,
        searchable_text,
        flags=re.IGNORECASE,
    )

    domains = re.findall(
        DOMAIN_PATTERN,
        searchable_text,
        flags=re.IGNORECASE,
    )

    filenames = re.findall(
        FILENAME_PATTERN,
        searchable_text,
        flags=re.IGNORECASE,
    )

    clean_filenames = unique_sorted(filenames)

    clean_domains = filter_domains(
        domains=domains,
        filenames=clean_filenames,
    )

    return {
        "ipv4_addresses": unique_sorted(ipv4_addresses),
        "urls": unique_sorted(urls),
        "domains": clean_domains,
        "filenames": clean_filenames,
    }
def save_results(
    alert: dict[str, Any],
    iocs: dict[str, list[str]],
    output_path: Path,
) -> None:
    """Save the alert together with extracted IOCs."""

    result = alert.copy()
    result["extracted_iocs"] = iocs

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=2)
def print_results(iocs: dict[str, list[str]]) -> None:
    """Print extracted IOCs in a readable format."""

    print("=" * 60)
    print("EXTRACTED INDICATORS OF COMPROMISE")
    print("=" * 60)

    for category, values in iocs.items():
        print(f"\n{category.replace('_', ' ').title()}")

        if not values:
            print("- None found")
            continue

        for value in values:
            print(f"- {value}")
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Extract IOCs from a SOC alert."
    )

    parser.add_argument(
        "alert_file",
        type=Path,
        help="Path to the alert JSON file.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("alerts/encoded_powershell_iocs.json"),
        help="Path for the IOC-enriched output file.",
    )

    args = parser.parse_args()

    try:
        alert = load_alert(args.alert_file)
        iocs = extract_iocs(alert)

        save_results(
            alert=alert,
            iocs=iocs,
            output_path=args.output,
        )

        print_results(iocs)
        print(f"\nSaved to: {args.output.resolve()}")

    except (FileNotFoundError, json.JSONDecodeError) as error:
        print(f"Error: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()