import argparse
import json
from pathlib import Path
from typing import Any

from ai.llm_client import analyze_alert, save_report
from ai.prompt_builder import build_prompt, save_prompt
from enrichment.enrich_alert import enrich_alert
from ioc.extractor import extract_iocs
from ioc.relationships import build_relationships
from mitre.mapper import load_json, map_techniques
def run_pipeline(
    alert_file: Path,
    rules_file: Path,
    output_directory: Path,
    provider: str = "ollama",
    model: str = "qwen3:8b",
) -> dict[str, Any]:
    """Run the complete SOC alert analysis pipeline."""

    print("[1/7] Loading alert...")
    alert = load_json(alert_file)

    print("[2/7] Enriching alert...")
    enriched_alert = enrich_alert(alert)

    print("[3/7] Mapping verified MITRE techniques...")
    rules = load_json(rules_file)
    mitre_techniques = map_techniques(enriched_alert, rules)
    enriched_alert["verified_mitre_attack"] = mitre_techniques

    print("[4/7] Extracting IOCs...")
    extracted_iocs = extract_iocs(enriched_alert)
    enriched_alert["extracted_iocs"] = extracted_iocs

    print("[5/7] Building IOC relationships...")
    relationships = build_relationships(enriched_alert)
    enriched_alert["ioc_relationships"] = relationships

    print("[6/7] Building AI prompt...")
    prompt = build_prompt(enriched_alert)

    print("[7/7] Running AI analysis...")
    ai_report = analyze_alert(
        provider=provider,
        model=model,
        prompt=prompt,
    )

    output_directory.mkdir(parents=True, exist_ok=True)

    final_json_path = output_directory / "final_analysis.json"
    prompt_path = output_directory / "ai_prompt.txt"
    report_path = output_directory / "ai_soc_report.txt"

    with final_json_path.open("w", encoding="utf-8") as file:
        json.dump(enriched_alert, file, indent=2)

    save_prompt(prompt, prompt_path)
    save_report(ai_report, report_path)

    return {
        "alert": enriched_alert,
        "ai_report": ai_report,
        "final_json_path": final_json_path,
        "prompt_path": prompt_path,
        "report_path": report_path,
    }
def print_summary(result: dict[str, Any]) -> None:
    """Print a short summary after the pipeline finishes."""

    alert = result["alert"]
    enrichment = alert.get("enrichment", {})
    techniques = alert.get("verified_mitre_attack", [])
    iocs = alert.get("extracted_iocs", {})

    print("\n" + "=" * 60)
    print("SOC AI PIPELINE COMPLETED")
    print("=" * 60)

    print(f"Alert: {alert.get('alert_title', 'Unknown')}")
    print(
        "Risk: "
        f"{enrichment.get('calculated_risk_level', 'Unknown')} "
        f"({enrichment.get('calculated_risk_score', 0)}/100)"
    )

    print(f"MITRE techniques matched: {len(techniques)}")

    total_iocs = sum(
        len(values)
        for values in iocs.values()
        if isinstance(values, list)
    )

    print(f"IOCs extracted: {total_iocs}")
    print(f"Final JSON: {result['final_json_path'].resolve()}")
    print(f"AI prompt: {result['prompt_path'].resolve()}")
    print(f"AI report: {result['report_path'].resolve()}")
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the complete AI-assisted SOC triage pipeline."
    )

    parser.add_argument(
        "alert_file",
        type=Path,
        help="Path to the raw alert JSON file.",
    )

    parser.add_argument(
        "--rules",
        type=Path,
        default=Path("mitre/rules.json"),
        help="Path to the MITRE rules file.",
    )

    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports/pipeline_output"),
        help="Directory where pipeline results will be saved.",
    )

    parser.add_argument(
        "--provider",
        choices=["ollama", "openai"],
        default="ollama",
        help="AI provider. Default: ollama",
    )

    parser.add_argument(
        "--model",
        default="qwen3:8b",
        help="AI model name. Default: qwen3:8b",
    )

    args = parser.parse_args()

    try:
        result = run_pipeline(
            alert_file=args.alert_file,
            rules_file=args.rules,
            output_directory=args.output_dir,
            provider=args.provider,
            model=args.model,
        )

        print_summary(result)

    except Exception as error:
        print(f"\nPipeline failed: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()