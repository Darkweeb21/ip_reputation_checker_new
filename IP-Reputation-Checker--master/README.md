# IP Reputation OSINT Tool

A free, multi-source IP reputation and enrichment tool built for cybersecurity analysis and learning.  
This project correlates multiple trusted OSINT threat intelligence sources to evaluate the reputation of an IP address and produces an explainable risk score.

The tool is designed to mimic how real SOC enrichment pipelines work — by combining independent signals instead of relying on a single source.

## Key Features
- Multi-source IP reputation analysis
- Uses trusted OSINT sources:
  - AbuseIPDB (community abuse reports)
  - abuse.ch ThreatFox (malware infrastructure)
  - AlienVault OTX (threat intelligence pulses)
  - VirusTotal (multi-vendor detection consensus)
  - IPinfo (organization, ASN, and geolocation context)
- Explainable per-source scoring
- Normalized final risk score (0–10)
- Batch IP processing via command line arguments
- Private / internal IP detection (RFC1918-aware)
- Graceful error handling and API-safe design

## How It Works
Each IP address is validated and enriched using multiple independent OSINT sources.  
Each source contributes a bounded score based on the confidence and type of signal it provides.  
The combined score is then normalized to a 0–10 scale to produce a final risk rating.

This approach reduces false positives and mirrors real-world threat intelligence correlation practices.

## Example Use Case
- SOC log enrichment
- Incident investigation
- Security learning and research
- Understanding IP reputation scoring logic

> ⚠️ Note: This repository currently contains the core working logic.  
> CLI packaging and distribution will be added in a future update.

## Disclaimer
This tool is intended for educational and research purposes only.  
It relies on third-party OSINT services and is subject to their rate limits and data accuracy.
