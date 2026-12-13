import difflib
import json
import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import requests
from bs4 import BeautifulSoup

CONFIG_FILE = "config.json"
BASELINE_FILE = "bullseye_baselines.json"
LOG_FILE = "bullseye.log"

DEFACEMENT_KEYWORDS = [
    "hacked by",
    "owned by",
    "defaced by",
    "greetz to",
    "cyber army",
    "security breached",
]

HEADERS = {
    "User-Agent": "BULLSEYE-Defensive-Monitor/1.0 (+passive-security-research)"
}


def log_event(message):
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    line = f"[{timestamp}] {message}"
    print(line, flush=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def load_json(path, default):
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)


def get_dns_records(domain):
    records = {"A": [], "NS": []}
    for rtype in ("A", "NS"):
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=5.0)
            records[rtype] = sorted(str(rdata).rstrip(".") for rdata in answers)
        except Exception as e:
            records[rtype] = [f"ERR:{type(e).__name__}"]
    return records


def check_virustotal(domain, api_key):
    if not api_key:
        return None
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    resp = requests.get(url, headers={"x-apikey": api_key}, timeout=10)
    if resp.status_code != 200:
        return {"error": f"HTTP {resp.status_code}"}
    stats = (
        resp.json()
        .get("data", {})
        .get("attributes", {})
        .get("last_analysis_stats", {})
    )
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
    }


def extract_page_features(html):
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.extract()
    visible_text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).strip()

    raw_soup = BeautifulSoup(html, "html.parser")
    external_scripts = sorted(
        {
            s.get("src").strip()
            for s in raw_soup.find_all("script", src=True)
            if s.get("src").strip()
        }
    )
    return visible_text, external_scripts


def monitor_target(url, baselines, config, vt_key):
    domain = urlparse(url).netloc
    log_event(f"=== Checking {url} ({domain}) ===")

    try:
        resp = requests.get(url, headers=HEADERS, timeout=15)
        log_event(f"[HTTP] Status: {resp.status_code} | Size: {len(resp.text)} bytes")
    except Exception as e:
        log_event(f"[BULLSEYE ERROR] Failed to fetch {url}: {e}")
        return

    visible_text, external_scripts = extract_page_features(resp.text)
    dns_now = get_dns_records(domain)

    log_event(f"[DNS] A records: {dns_now['A']} | NS records: {dns_now['NS']}")
    log_event(f"[SCRIPTS] Found {len(external_scripts)} external scripts")
    for s in external_scripts:
        log_event(f"   -> {s}")

    lower_text = visible_text.lower()
    matched_keywords = [kw for kw in DEFACEMENT_KEYWORDS if kw in lower_text]
    if matched_keywords:
        log_event(f"[BULLSEYE ALERT] Defacement keywords found on {url}: {matched_keywords}")
    else:
        log_event("[KEYWORDS] Clean (0 defacement keywords found)")

    vt_result = check_virustotal(domain, vt_key)
    if vt_result:
        log_event(f"[VIRUSTOTAL] {vt_result}")
    else:
        log_event("[VIRUSTOTAL] Skipped (VT_API_KEY not set)")

    if url not in baselines:
        baselines[url] = {
            "saved_at": datetime.now(timezone.utc).isoformat(),
            "dns": dns_now,
            "external_scripts": external_scripts,
            "visible_text": visible_text[:15000],
        }
        log_event(f"[BULLSEYE INIT] Baseline saved to {BASELINE_FILE} for {url}")
        return

    prev = baselines[url]
    similarity = difflib.SequenceMatcher(
        None, prev.get("visible_text", ""), visible_text[:15000]
    ).ratio()
    log_event(
        f"[DIFF] Content similarity vs baseline: {similarity:.2%} "
        f"(threshold: {config.get('similarity_threshold', 0.65):.0%})"
    )

    if similarity < config.get("similarity_threshold", 0.65):
        log_event(f"[BULLSEYE ALERT] Major content change on {url} (similarity {similarity:.2%})")

    new_scripts = sorted(set(external_scripts) - set(prev.get("external_scripts", [])))
    if new_scripts:
        log_event(f"[BULLSEYE ALERT] New external scripts on {url}: {new_scripts}")
    else:
        log_event("[SCRIPTS DIFF] No new external scripts")

    if dns_now != prev.get("dns"):
        log_event(f"[BULLSEYE ALERT] DNS changed on {url}: {prev.get('dns')} -> {dns_now}")
    else:
        log_event("[DNS DIFF] DNS matches baseline")


def main():
    config = load_json(CONFIG_FILE, {})
    watchlist = config.get("watchlist", [])
    delay = config.get("request_delay_seconds", 3)
    vt_key = os.getenv("VT_API_KEY", "").strip()

    if not watchlist:
        log_event("[BULLSEYE ERROR] No URLs in config.json watchlist.")
        return

    baselines = load_json(BASELINE_FILE, {})
    log_event(f"Starting BULLSEYE scan across {len(watchlist)} target(s)...")

    for i, url in enumerate(watchlist):
        monitor_target(url, baselines, config, vt_key)
        if i < len(watchlist) - 1:
            log_event(f"Waiting {delay}s before next target...")
            time.sleep(delay)

    save_json(BASELINE_FILE, baselines)
    log_event(f"Scan complete. Local data updated in {BASELINE_FILE} and logged to {LOG_FILE}.")


if __name__ == "__main__":
    main()
