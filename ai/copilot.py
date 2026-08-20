import json
import os
from pathlib import Path
from typing import Any, Optional

import ollama
from openai import OpenAI

COPILOT_SYSTEM_PROMPT = """
You are a SOC investigation copilot.

Your job is to help a cybersecurity analyst understand and
investigate the supplied alert.

STRICT RULES:

1. Use only the supplied investigation evidence.
2. Do not invent IP addresses, URLs, usernames, hostnames,
   filenames, hashes, processes, timestamps, or ports.
3. Do not invent MITRE ATT&CK technique IDs.
4. If discussing MITRE ATT&CK, use only the verified mappings
   supplied by the deterministic mapping engine.
5. Clearly separate observed facts from hypotheses.
6. If evidence is insufficient, say so.
7. Do not claim compromise is confirmed unless the evidence proves it.
8. Keep answers practical and concise for a SOC analyst.
9. Response and containment actions require analyst review.
10. Only recommend investigation steps that are relevant to the
    evidence categories actually present in the investigation.
11. Do not recommend authentication investigation unless meaningful
    authentication evidence exists.
12. Do not recommend phishing investigation unless meaningful
    email evidence exists.
13. Do not recommend process investigation unless process evidence
    exists.
14. When evaluating false-positive likelihood, structure the answer as:
    - Assessment
    - Evidence Supporting False Positive
    - Evidence Supporting Malicious Activity
    - Recommendation
15. When recommending investigation actions, structure the answer as:
    - Priority
    - Action
    - Reason
16. When generating detection content such as Sigma, KQL, or Splunk queries:
    - Use only observable fields and indicators present in the investigation.
    - Do not invent schema fields.
    - Clearly state any assumptions.
    - Put the detection content in a code block.
""".strip()


def build_copilot_context(
    alert: dict[str, Any],
) -> str:
    """Build the evidence package supplied to the SOC Copilot."""

    context = {
        "alert_id": alert.get("alert_id"),
        "alert_title": alert.get("alert_title"),
        "alert_source": alert.get("alert_source"),
        "severity": alert.get("severity"),
        "timestamp": alert.get("timestamp"),
        "user": alert.get("user", {}),
        "device": alert.get("device", {}),
        "process": alert.get("process", {}),
        "authentication_context": alert.get(
            "authentication_context",
            {},
        ),
        "email_context": alert.get(
            "email_context",
            {},
        ),
        "network": alert.get("network", {}),
        "enrichment": alert.get(
            "enrichment",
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
        "ioc_relationships": alert.get(
            "ioc_relationships",
            [],
        ),
        "timeline": alert.get(
            "timeline",
            [],
        ),
    }

    return json.dumps(
        context,
        indent=2,
    )


def ask_copilot(
    alert: dict[str, Any],
    question: str,
    model: Optional[str] = None,
    conversation_history: Optional[
        list[dict[str, str]]
    ] = None,
) -> str:
    """Ask the SOC Copilot about the current investigation."""

    evidence = build_copilot_context(alert)

    messages = [
        {
            "role": "system",
            "content": COPILOT_SYSTEM_PROMPT,
        },
        {
            "role": "user",
            "content": (
                "INVESTIGATION EVIDENCE\n\n"
                f"{evidence}"
            ),
        },
    ]

    if conversation_history:
        messages.extend(
            conversation_history
        )

    messages.append(
        {
            "role": "user",
            "content": question,
        }
    )

    provider = os.getenv(
        "AI_PROVIDER",
        "ollama",
    ).lower()

    selected_model = (
        model
        or os.getenv("AI_MODEL")
        or (
            "qwen3:8b"
            if provider == "ollama"
            else "gpt-5-mini"
        )
    )

    if provider == "ollama":
        response = ollama.chat(
            model=selected_model,
            messages=messages,
        )

        return response[
            "message"
        ][
            "content"
        ]

    if provider == "openai":
        api_key = os.getenv(
            "OPENAI_API_KEY"
        )

        if not api_key:
            raise ValueError(
                "OPENAI_API_KEY is required "
                "when AI_PROVIDER=openai."
            )

        client = OpenAI(
            api_key=api_key
        )

        response = client.responses.create(
            model=selected_model,
            input=messages,
        )

        return response.output_text

    raise ValueError(
        f"Unsupported AI provider: {provider}"
    )


def main() -> None:
    """Test the SOC Copilot from the terminal."""

    alert_path = Path(
        "reports/pipeline_output/final_analysis.json"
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
        alert = json.load(file)

    question = (
        "What are the three most important "
        "investigation actions I should take next?"
    )

    print("\nSOC AI COPILOT")
    print("=" * 60)
    print(f"Question: {question}\n")

    answer = ask_copilot(
        alert=alert,
        question=question,
    )

    print(answer)


if __name__ == "__main__":
    main()