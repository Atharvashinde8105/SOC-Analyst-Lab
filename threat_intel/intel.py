import ipaddress
from urllib.parse import urlparse
import os
import requests

from dotenv import load_dotenv

load_dotenv()


def classify_ip(ip_address: str) -> dict:
    """Classify an IP address using deterministic local checks."""

    try:
        ip = ipaddress.ip_address(ip_address)
    except ValueError:
        return {
            "value": ip_address,
            "type": "ipv4",
            "classification": "invalid",
            "routable": False,
        }

    documentation_networks = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    ]

    if any(
        ip in network
        for network in documentation_networks
    ):
        classification = "documentation"

    elif ip.is_loopback:
        classification = "loopback"

    elif ip.is_multicast:
        classification = "multicast"

    elif ip.is_private:
        classification = "private"

    elif ip.is_reserved:
        classification = "reserved"

    else:
        classification = "public"

    return {
        "value": ip_address,
        "type": "ipv4",
        "classification": classification,
        "routable": ip.is_global,
    }
def lookup_virustotal_ip(
    ip_address: str,
) -> dict:
    """Look up a public IP using VirusTotal API v3."""

    api_key = os.getenv(
        "VIRUSTOTAL_API_KEY"
    )

    if not api_key:
        return {
            "provider": "VirusTotal",
            "status": "not_configured",
            "value": ip_address,
        }

    url = (
        "https://www.virustotal.com/api/v3/"
        f"ip_addresses/{ip_address}"
    )

    try:
        response = requests.get(
            url,
            headers={
                "x-apikey": api_key,
            },
            timeout=10,
        )

    except requests.RequestException as error:
        return {
            "provider": "VirusTotal",
            "status": "error",
            "value": ip_address,
            "error": str(error),
        }

    if response.status_code != 200:
        return {
            "provider": "VirusTotal",
            "status": "error",
            "value": ip_address,
            "http_status": response.status_code,
        }

    data = response.json()

    attributes = (
        data.get("data", {})
        .get("attributes", {})
    )

    stats = attributes.get(
        "last_analysis_stats",
        {},
    )

    return {
        "provider": "VirusTotal",
        "status": "success",
        "value": ip_address,
        "malicious": stats.get(
            "malicious",
            0,
        ),
        "suspicious": stats.get(
            "suspicious",
            0,
        ),
        "harmless": stats.get(
            "harmless",
            0,
        ),
        "undetected": stats.get(
            "undetected",
            0,
        ),
        "reputation": attributes.get(
            "reputation",
        ),
        "country": attributes.get(
            "country",
        ),
        "asn": attributes.get(
            "asn",
        ),
        "as_owner": attributes.get(
            "as_owner",
        ),
    }

def classify_url(url: str) -> dict:
    """Extract useful threat-intelligence context from a URL."""

    try:
        parsed = urlparse(url)

        hostname = parsed.hostname
        port = parsed.port

    except ValueError:
        hostname = None
        port = None

    return {
        "value": url,
        "type": "url",
        "hostname": hostname,
        "port": port,
        "scheme": (
            parsed.scheme
            if "parsed" in locals()
            else None
        ),
    }

def should_query_external_intel(
    classification: str,
) -> bool:
    """Only query external reputation for public IPs."""

    return classification == "public"

def enrich_iocs(iocs: dict) -> list:
    """
    Enrich extracted IOCs using deterministic local analysis.

    No external threat-intelligence API is used here.
    """

    enriched = []

    for ip_address in iocs.get("ipv4", []):
        local_result = classify_ip(
        ip_address
    )

    classification = local_result.get(
        "classification",
        "unknown",
    )

    if should_query_external_intel(
        classification
    ):
        local_result["external_reputation"] = (
            lookup_virustotal_ip(
                ip_address
            )
        )

    else:
        local_result[
            "external_reputation"
        ] = {
            "provider": "VirusTotal",
            "status": "skipped",
            "reason": (
                "External lookup is only performed "
                "for public IP addresses."
            ),
        }

    enriched.append(
        local_result
    )

    for url in iocs.get("urls", []):
        enriched.append(
            classify_url(url)
        )

    return enriched
if __name__ == "__main__":
    sample_iocs = {
        "ipv4": [
            "10.20.15.34",
            "192.0.2.20",
            "8.8.8.8",
        ],
        "urls": [
            "http://192.0.2.20:8080/payload.ps1",
            "https://example.com/login",
        ],
    }

    results = enrich_iocs(sample_iocs)

    for item in results:
        print(item)