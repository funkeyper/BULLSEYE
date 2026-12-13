# BULLSEYE

BULLSEYE is a lightweight defensive monitoring tool designed to track public web integrity, DNS records, script changes, and threat-reputation signals for watched domains.

## Features
- Detects defacement keywords in visible page text.
- Flags newly added external `<script>` tags on monitored pages.
- Tracks changes in `A` and `NS` DNS records.
- Compares current page text against a stored baseline using similarity scoring.
- Optionally queries VirusTotal domain analysis when `VT_API_KEY` is set.

## Setup
```bash
pip install -r requirements.txt
export VT_API_KEY="your_optional_virustotal_api_key"
python monitor.py
```

## Responsible Use
BULLSEYE is strictly for passive, defensive monitoring using public responses and authorized APIs. Do not use it to probe, attack, or overload third-party systems. Report confirmed security incidents privately to the affected organization or national cyber response authorities.
