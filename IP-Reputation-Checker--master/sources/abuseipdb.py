import requests
from config import ABUSEIPDB_API_KEY

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

def check_abuseipdb(ip: str) -> dict:
    """
    Query AbuseIPDB for IP reputation.
    """
    if not ABUSEIPDB_API_KEY or "PASTE_" in ABUSEIPDB_API_KEY:
        return {"error": "AbuseIPDB API key not configured"}

    headers = {
        "Accept": "application/json",
        "Key": ABUSEIPDB_API_KEY
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": True
    }

    try:
        response = requests.get(
            ABUSEIPDB_URL,
            headers=headers,
            params=params,
            timeout=10
        )
        response.raise_for_status()

        data = response.json().get("data", {})

        return {
            "source": "AbuseIPDB",
            "confidence": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "last_reported": data.get("lastReportedAt")
        }

    except requests.exceptions.RequestException as e:
        return {"source": "AbuseIPDB", "error": str(e)}
