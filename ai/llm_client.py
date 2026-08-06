import argparse
import os
from pathlib import Path

from dotenv import load_dotenv
from ollama import Client as OllamaClient
from openai import OpenAI


def load_prompt(file_path: Path) -> str:
    """Load the prepared SOC triage prompt."""

    if not file_path.exists():
        raise FileNotFoundError(f"Prompt file not found: {file_path}")

    with file_path.open("r", encoding="utf-8") as file:
        return file.read()


def analyze_with_openai(prompt: str, model: str) -> str:
    """Send the prompt to OpenAI."""

    load_dotenv()

    api_key = os.getenv("OPENAI_API_KEY")

    if not api_key:
        raise ValueError(
            "OPENAI_API_KEY was not found in the .env file."
        )

    client = OpenAI(api_key=api_key)

    response = client.responses.create(
        model=model,
        input=prompt,
    )

    return response.output_text


def analyze_with_ollama(prompt: str, model: str) -> str:
    """Send the prompt to a locally running Ollama model."""

    client = OllamaClient(host="http://localhost:11434")

    response = client.chat(
        model=model,
        messages=[
            {
                "role": "user",
                "content": prompt,
            }
        ],
    )

    return response["message"]["content"]


def analyze_alert(provider: str, model: str, prompt: str) -> str:
    """Send the prompt to the selected AI provider."""

    if provider == "openai":
        return analyze_with_openai(prompt, model)

    if provider == "ollama":
        return analyze_with_ollama(prompt, model)

    raise ValueError(
        f"Unsupported provider: {provider}. "
        "Choose openai or ollama."
    )


def save_report(report: str, output_path: Path) -> None:
    """Save the AI-generated SOC report."""

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        file.write(report)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate an AI-assisted SOC triage report."
    )

    parser.add_argument(
        "prompt_file",
        type=Path,
        help="Path to the prepared AI triage prompt.",
    )

    parser.add_argument(
        "--provider",
        choices=["openai", "ollama"],
        default="ollama",
        help="AI provider to use. Default: ollama",
    )

    parser.add_argument(
        "--model",
        help="Model name. A default is selected for each provider.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports/ai_soc_report.txt"),
        help="Path where the AI report will be saved.",
    )

    args = parser.parse_args()

    default_models = {
        "openai": "gpt-5-mini",
        "ollama": "qwen3:8b",
    }

    model = args.model or default_models[args.provider]

    try:
        prompt = load_prompt(args.prompt_file)

        print(f"Provider: {args.provider}")
        print(f"Model: {model}")
        print("Sending alert evidence to the AI...")

        report = analyze_alert(
            provider=args.provider,
            model=model,
            prompt=prompt,
        )

        save_report(report, args.output)

        print("AI SOC report generated successfully.")
        print(f"Saved to: {args.output.resolve()}")

    except FileNotFoundError as error:
        print(f"File error: {error}")
        raise SystemExit(1)

    except ValueError as error:
        print(f"Configuration error: {error}")
        raise SystemExit(1)

    except Exception as error:
        print(f"AI request failed: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()