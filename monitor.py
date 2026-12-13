import difflib
import hashlib
import json
import os
import time
from datetime import datetime, timezone
import dns.resolver
import requests
from bs4 import BeautifulSoup

BASELINE_FILE = "bullseye_baselines.json"
CONFIG_FILE = "config.json"
DEFACEMENT_KEYWORDS = [
    "hacked by",
    "pwned by",
    "owned by",
    "defaced by",
    "cyber army",
]
VT_API_KEY = os.getenv("VT_API_KEY", "")


def load_json(path, default):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return default


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def get_dns_records(domain):
    records = {}
    for rtype in ["A", "NS"]:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            records[rtype] = sorted([r.to_text() for r in answers])
        except Exception:
            records[rtype] = []
    return records


def check_virustotal(domain):
    if not VT_API_KEY:
        return None
    headers = {"x-apikey": VT_API_KEY}
    resp = requests.get(
        f"https://www.virustotal.com/api/v3/domains/{domain}",
        headers=headers,
        timeout=15,
    )
    if resp.status_code == 200:
        stats = (
            resp.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        return stats.get("malicious", 0)
    return None


def analyze_page(url):
    headers = {"User-Agent": "BULLSEYE-Monitor/1.0 (Defensive Cyber Monitoring)"}
    resp = requests.get(url, headers=headers, timeout=20, allow_redirects=True)
    soup = BeautifulSoup(resp.text, "html.parser")

    title = soup.title.string.strip() if soup.title and soup.title.string else ""
    visible_text = " ".join(soup.stripped_strings)
    external_scripts = sorted(
        {
            tag["src"]
            for tag in soup.find_all("script", src=True)
            if tag["src"].startswith("http")
        }
    )
    text_hash = hashlib.sha256(visible_text.encode("utf-8")).hexdigest()

    return {
        "status_code": resp.status_code,
        "final_url": resp.url,
        "title": title,
        "text_hash": text_hash,
        "visible_text": visible_text,
        "external_scripts": external_scripts,
    }


def send_alert(url, alerts):
    timestamp = datetime.now(timezone.utc).isoformat()
    print(f"\n[BULLSEYE ALERT] {timestamp} | {url}")
    for item in alerts:
        print(f"  - {item}")


def run_bullseye():
    config = load_json(
        CONFIG_FILE,
        {
            "similarity_threshold": 0.65,
            "request_delay_seconds": 3,
            "watchlist": ["https://example.gov.ng", "https://example.com.ng"],
        },
    )
    baselines = load_json(BASELINE_FILE, {})
    threshold = config.get("similarity_threshold", 0.65)
    delay = config.get("request_delay_seconds", 3)
    watchlist = config.get("watchlist", [])

    for url in watchlist:
        domain = url.replace("https://", "").replace("http://", "").split("/")[0]
        alerts = []

        try:
            current = analyze_page(url)
            current["dns"] = get_dns_records(domain)
            vt_malicious = check_virustotal(domain)

            lower_text = current["visible_text"].lower()
            matched_kw = [kw for kw in DEFACEMENT_KEYWORDS if kw in lower_text]
            if matched_kw:
                alerts.append(f"Defacement keyword detected: {matched_kw}")

            if vt_malicious and vt_malicious > 0:
                alerts.append(
                    f"VirusTotal flagged domain as malicious ({vt_malicious} engines)"
                )

            prev = baselines.get(url)
            if prev:
                if current["dns"] != prev.get("dns"):
                    alerts.append(f"DNS changed: {prev.get('dns')} -> {current['dns']}")

                new_scripts = set(current["external_scripts"]) - set(
                    prev.get("external_scripts", [])
                )
                if new_scripts:
                    alerts.append(
                        f"New external script(s) injected: {list(new_scripts)}"
                    )

                similarity = difflib.SequenceMatcher(
                    None, prev.get("visible_text", ""), current["visible_text"]
                ).ratio()
                if similarity < threshold:
                    alerts.append(
                        f"Major content/layout shift detected (similarity: {similarity:.0%})"
                    )
            else:
                print(f"[BULLSEYE INIT] Baseline saved for {url}")

            if alerts:
                send_alert(url, alerts)

            baselines[url] = current
            save_json(BASELINE_FILE, baselines)
            time.sleep(delay)

        except Exception as e:
            print(f"[BULLSEYE ERROR] Failed to check {url}: {e}")


if __name__ == "__main__":
    run_bullseye()
