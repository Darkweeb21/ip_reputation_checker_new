import requests
import json

url = "https://cybersechub.onrender.com/ip-checker"
ip = "195.3.221.8"

r = requests.get(url, params={"ip": ip})
print("Status:", r.status_code)
print("Headers:", r.headers.get("content-type"))
print("Raw text:\n", r.text[:1000])  # first 1000 chars

try:
    print("\nJSON:\n", json.dumps(r.json(), indent=2))
except Exception as e:
    print("\n❌ Not JSON:", e)
