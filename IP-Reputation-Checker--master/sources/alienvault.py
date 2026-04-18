import requests
from config import ALIENVAULT_API_KEY

OTX_IP_URL = "https://otx.alienvault.com/api/v1/indicators/IPv4/{}/general"

def check_alienvault(ip: str) -> dict:
    """
    Query AlienVault OTX for IP reputation.
    """
    if not ALIENVAULT_API_KEY or "PASTE_" in ALIENVAULT_API_KEY:
        return {"source": "AlienVault", "error": "API key not configured"}

    headers = {
        "X-OTX-API-KEY": ALIENVAULT_API_KEY
    }

    try:
        response = requests.get(
            OTX_IP_URL.format(ip),
            headers=headers,
            timeout=10
        )
        response.raise_for_status()
        data = response.json()

        pulses = data.get("pulse_info", {}).get("pulses", [])

        return {
            "source": "AlienVault",
            "pulse_count": len(pulses),
            "malicious": len(pulses) > 0,
            "tags": list(
                {tag for pulse in pulses for tag in pulse.get("tags", [])}
            )
        }

    except requests.exceptions.RequestException as e:
        return {"source": "AlienVault", "error": str(e)}
