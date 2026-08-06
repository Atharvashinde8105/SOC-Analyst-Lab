import argparse
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def load_alert(file_path: Path) -> dict[str, Any]:
    """Load an IOC-enriched alert from JSON."""

    if not file_path.exists():
        raise FileNotFoundError(f"Alert file not found: {file_path}")

    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)
def analyze_url(url: str) -> dict[str, Any]:
    """Extract useful components from a URL."""

    parsed_url = urlparse(url)

    filename = Path(parsed_url.path).name or None

    return {
        "url": url,
        "scheme": parsed_url.scheme,
        "host": parsed_url.hostname,
        "port": parsed_url.port,
        "path": parsed_url.path,
        "filename": filename,
    }
def build_relationships(alert: dict[str, Any]) -> list[dict[str, Any]]:
    """Build relationships between processes, URLs, IPs, and files."""

    relationships: list[dict[str, Any]] = []

    process = alert.get("process", {})
    iocs = alert.get("extracted_iocs", {})

    process_name = process.get("process_name", "Unknown process")
    parent_process = process.get("parent_process")

    if parent_process:
        relationships.append(
            {
                "source": parent_process,
                "relationship": "spawned",
                "target": process_name,
                "evidence": "Observed process parent-child relationship.",
            }
        )

    for url in iocs.get("urls", []):
        url_details = analyze_url(url)

        relationships.append(
            {
                "source": process_name,
                "relationship": "connected_to",
                "target": url,
                "evidence": "The alert associates the process with this URL.",
            }
        )

        if url_details["host"]:
            relationships.append(
                {
                    "source": url,
                    "relationship": "hosted_on",
                    "target": url_details["host"],
                    "evidence": "Host extracted directly from the URL.",
                }
            )

        if url_details["filename"]:
            relationships.append(
                {
                    "source": process_name,
                    "relationship": "attempted_to_download",
                    "target": url_details["filename"],
                    "evidence": f"Filename extracted from URL path: {url}",
                }
            )

            relationships.append(
                {
                    "source": url_details["filename"],
                    "relationship": "downloaded_from",
                    "target": url,
                    "evidence": "The filename appears in the URL path.",
                }
            )

    return relationships
def save_results(
    alert: dict[str, Any],
    relationships: list[dict[str, Any]],
    output_path: Path,
) -> None:
    """Save the alert together with IOC relationships."""

    result = alert.copy()
    result["ioc_relationships"] = relationships

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=2)
def print_results(relationships: list[dict[str, Any]]) -> None:
    """Print IOC relationships in a readable format."""

    print("=" * 60)
    print("IOC RELATIONSHIPS")
    print("=" * 60)

    if not relationships:
        print("No relationships found.")
        return

    for relationship in relationships:
        print(
            f"\n{relationship['source']} "
            f"--[{relationship['relationship']}]--> "
            f"{relationship['target']}"
        )
        print(f"Evidence: {relationship['evidence']}")
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build relationships between extracted IOCs."
    )

    parser.add_argument(
        "alert_file",
        type=Path,
        help="Path to the IOC-enriched alert JSON file.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("alerts/encoded_powershell_relationships.json"),
        help="Path for the relationship-enriched output file.",
    )

    args = parser.parse_args()

    try:
        alert = load_alert(args.alert_file)
        relationships = build_relationships(alert)

        save_results(
            alert=alert,
            relationships=relationships,
            output_path=args.output,
        )

        print_results(relationships)
        print(f"\nSaved to: {args.output.resolve()}")

    except (FileNotFoundError, json.JSONDecodeError) as error:
        print(f"Error: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()