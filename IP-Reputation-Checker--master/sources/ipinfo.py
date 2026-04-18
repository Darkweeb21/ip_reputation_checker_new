import requests
from config import IPINFO_API_KEY

def check_ipinfo(ip: str) -> dict:
    """
    Query IPinfo for ASN, ISP, and geo context.
    """
    if not IPINFO_API_KEY or "PASTE_" in IPINFO_API_KEY:
        return {"source": "IPinfo", "error": "API key not configured"}

    url = f"https://ipinfo.io/{ip}?token={IPINFO_API_KEY}"

    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        data = response.json()

        org = data.get("org", "")
        asn = org.split()[0] if org else None

        hosting_keywords = [
            "amazon", "google", "microsoft", "cloudflare",
            "digitalocean", "ovh", "linode", "azure"
        ]

        hosting = any(k in org.lower() for k in hosting_keywords)

        return {
            "source": "IPinfo",
            "org": org,
            "asn": asn,
            "country": data.get("country"),
            "city": data.get("city"),
            "region": data.get("region"),
            "hosting": hosting
        }

    except requests.exceptions.RequestException as e:
        return {"source": "IPinfo", "error": str(e)}
