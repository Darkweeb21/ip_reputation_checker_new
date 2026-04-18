import requests
from config import VT_API_KEY

VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{}"

def check_virustotal(ip: str) -> dict:
    """
    Query VirusTotal IP reputation.
    """
    if not VT_API_KEY or "PASTE_" in VT_API_KEY:
        return {"source": "VirusTotal", "error": "API key not configured"}

    headers = {
        "x-apikey": VT_API_KEY
    }

    try:
        response = requests.get(
            VT_IP_URL.format(ip),
            headers=headers,
            timeout=10
        )
        response.raise_for_status()

        data = response.json().get("data", {}).get("attributes", {})

        stats = data.get("last_analysis_stats", {})

        return {
            "source": "VirusTotal",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": data.get("reputation", 0)
        }

    except requests.exceptions.RequestException as e:
        return {"source": "VirusTotal", "error": str(e)}
