import requests
from bs4 import BeautifulSoup

URL = "https://cybersechub.onrender.com/ip-checker"

def check_cyberhub(ip):
    try:
        r = requests.get(
            URL,
            params={"ip": ip},
            timeout=10
        )
        r.raise_for_status()

        soup = BeautifulSoup(r.text, "html.parser")

        # Locate the results table
        table = soup.find("table")
        if not table:
            return {}

        tbody = table.find("tbody")
        if not tbody:
            return {}

        row = tbody.find("tr")
        if not row:
            return {}

        cols = [td.get_text(strip=True) for td in row.find_all("td")]

        # UI order confirmed from your screenshot:
        # IP | Malicious | Suspicious | AS Owner | Country
        return {
            "ip": cols[0],
            "malicious": cols[1],
            "suspicious": cols[2],
            "as_owner": cols[3],
            "country": cols[4]
        }

    except Exception as e:
        return {
            "ip": ip,
            "malicious": "",
            "suspicious": "",
            "as_owner": "",
            "country": ""
        }
