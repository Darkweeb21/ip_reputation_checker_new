def score_abuseipdb(data):
    if "error" in data:
        return 0

    confidence = data.get("confidence", 0)

    if confidence >= 80:
        return 4
    elif confidence >= 50:
        return 3
    elif confidence >= 20:
        return 2
    elif confidence > 0:
        return 1
    return 0


def score_greynoise(data):
    if "error" in data:
        return 0

    classification = data.get("classification", "")

    if classification == "malicious":
        return 3
    elif classification == "suspicious":
        return 2
    return 0


def score_virustotal(data):
    if "error" in data:
        return 0

    malicious = data.get("malicious", 0)

    if malicious >= 10:
        return 3
    elif malicious >= 5:
        return 2
    elif malicious > 0:
        return 1
    return 0


def score_ipinfo(data):
    if "error" in data:
        return 0

    org = (data.get("org") or "").lower()

    trusted_orgs = ["google", "cloudflare", "microsoft"]

    for org_name in trusted_orgs:
        if org_name in org:
            return -3

    if data.get("hosting"):
        return 2

    return -1 if org else 0
def score_abuse_ch(data):
    if data.get("found"):
        return 3
    return 0


def score_alienvault(data):
    if data.get("malicious"):
        pulses = data.get("pulse_count", 0)
        if pulses >= 5:
            return 3
        elif pulses > 0:
            return 2
    return 0


def normalize_score(raw_score):
    """
    Normalize raw score to 0–10 range
    """
    min_score = -3
    max_score = 12

    normalized = int(((raw_score - min_score) / (max_score - min_score)) * 10)
    return max(0, min(10, normalized))

