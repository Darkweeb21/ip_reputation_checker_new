import requests

ABUSE_CH_URL = "https://threatfox.abuse.ch/export/json/ip/{}"

def check_abuse_ch(ip: str) -> dict:
    """
    Check IP against abuse.ch ThreatFox.
    404 means IP is NOT known malicious (this is normal).
    """
    try:
        response = requests.get(ABUSE_CH_URL.format(ip), timeout=10)

        # abuse.ch returns 404 if IP is clean
        if response.status_code == 404:
            return {
                "source": "abuse.ch",
                "found": False,
                "confidence": 0,
                "malware_families": []
            }

        response.raise_for_status()
        data = response.json()

        entries = data.get("data", [])

        return {
            "source": "abuse.ch",
            "found": True,
            "confidence": len(entries),
            "malware_families": list(
                {e.get("malware") for e in entries if e.get("malware")}
            )
        }

    except requests.exceptions.RequestException as e:
        return {"source": "abuse.ch", "error": str(e)}
