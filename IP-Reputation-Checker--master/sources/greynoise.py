import requests
from config import GREYNOISE_API_KEY

GREYNOISE_QUICK_URL = "https://api.greynoise.io/v2/noise/quick"

def check_greynoise(ip: str) -> dict:
    """
    GreyNoise Quick IP lookup.
    """
    if not GREYNOISE_API_KEY or "PASTE_" in GREYNOISE_API_KEY:
        return {"source": "GreyNoise", "error": "API key not configured"}

    headers = {
        "Accept": "application/json",
        "key": GREYNOISE_API_KEY
    }

    params = {
        "ip": ip
    }

    try:
        response = requests.get(
            GREYNOISE_QUICK_URL,
            headers=headers,
            params=params,
            timeout=10
        )
        response.raise_for_status()

        data = response.json()

        scanner_info = data.get("internet_scanner_intelligence", {})
        business_info = data.get("business_service_intelligence", {})

        return {
            "source": "GreyNoise",
            "found": scanner_info.get("found", False),
            "classification": scanner_info.get("classification"),
            "business_service": business_info.get("found", False),
            "trust_level": business_info.get("trust_level")
        }

    except requests.exceptions.RequestException as e:
        return {"source": "GreyNoise", "error": str(e)}
