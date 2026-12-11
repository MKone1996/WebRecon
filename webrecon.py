#!/usr/bin/env python3
"""
webrecon.py - Practical web enumeration tool for authorized lab / CTF / bug bounty use.

Only run this against targets you own or are explicitly authorized to test.

Tools & roles (deliberately non-overlapping):
  - feroxbuster : recursive directory/file brute-forcing on the target itself
                  (raft-medium or raft-large wordlist, user-selectable)
  - ffuf        : subdomain enumeration via HTTP Host-header fuzzing
                  (http://FUZZ.domain.tld) with auto-calibration against
                  wildcard DNS/catch-all vhosts
  - gobuster    : subdomain enumeration via DNS mode (direct resolver lookups)
                  - a different technique from ffuf, so results complement
                  each other rather than duplicate

Output:
  - Directory/file findings printed as a color-coded table:
        GREEN  = 2xx / 3xx (found)
        RED    = 404 (not found)
        YELLOW = anything else (401/403/500/503/etc. - worth a manual look)
  - Subdomains are flagged as "golden findings" (new attack surface) and
    shown in their own section, deduped across ffuf + gobuster.
  - Technology/CMS fingerprint (WordPress, Joomla, Drupal, Jenkins, Tomcat,
    phpMyAdmin, Magento, Laravel, Django, or "Custom / Unidentified") based
    on discovered paths + homepage headers/meta tags.
  - Final summary with counts, and CSV/JSON reports saved to disk.

Usage:
  python3 webrecon.py -t https://target.tld
  python3 webrecon.py -t https://target.tld --wordlist-size large
  python3 webrecon.py -t https://target.tld --skip-ffuf --skip-gobuster
  python3 webrecon.py -t https://target.tld --dir-wordlist /path/custom.txt \\
      --sub-wordlist /path/subdomains.txt

Requirements:
  - feroxbuster, ffuf, gobuster installed and in PATH
  - SecLists recommended at /usr/share/seclists (default paths below), or
    pass your own wordlists with --dir-wordlist / --sub-wordlist
  - pip install requests   (for homepage fingerprinting; optional, degrades gracefully)
"""

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from urllib.parse import urlparse

try:
    import requests
    HAVE_REQUESTS = True
except ImportError:
    HAVE_REQUESTS = False


# ---------------------------------------------------------------------------
# ANSI colors (ANSI-aware padding so tables stay aligned in a real terminal)
# ---------------------------------------------------------------------------

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def visible_len(s):
    return len(ANSI_RE.sub("", s))


def pad(s, width):
    extra = width - visible_len(s)
    return s + (" " * extra if extra > 0 else "")


def colorize_status(status):
    """Return (color, label) for a given HTTP status code."""
    if status is None:
        return YELLOW, "?"
    if status == 404:
        return RED, str(status)
    if 200 <= status < 300 or status in (301, 302, 307, 308):
        return GREEN, str(status)
    return YELLOW, str(status)


# ---------------------------------------------------------------------------
# Default wordlist locations (SecLists). Override with --dir-wordlist /
# --sub-wordlist if your install path differs.
# ---------------------------------------------------------------------------

DEFAULT_DIR_WORDLISTS = {
    "medium": "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "large": "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt",
}
DEFAULT_SUB_WORDLIST = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"

CMS_SIGNATURES = {
    "WordPress": ["wp-login.php", "wp-content", "wp-includes", "wp-json", "xmlrpc.php", "wp-admin"],
    "Joomla": ["administrator/", "components/com_", "modules/mod_", "templates/system", "joomla.xml"],
    "Drupal": ["sites/default", "changelog.txt", "core/misc/drupal.js", "user/login", "sites/all"],
    "Jenkins": ["jenkins", "script", "asynchpeople", "view/all", "securityrealm"],
    "Tomcat": ["manager/html", "docs/release-notes.txt", "host-manager"],
    "phpMyAdmin": ["phpmyadmin"],
    "Magento": ["skin/frontend", "app/etc/local.xml", "mage/cookies"],
    "Laravel": [".env", "vendor/laravel", "artisan"],
    "Django": ["__debug__", "static/admin", "admin/login"],
    "GitLab": ["users/sign_in", "help/instance_configuration"],
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def which(tool):
    return shutil.which(tool)


def run(cmd, timeout=None):
    print(f"[*] Running: {' '.join(cmd)}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        print(f"[!] Command timed out after {timeout}s: {' '.join(cmd)}")
        return -1, "", "timeout"
    except FileNotFoundError:
        print(f"[!] Tool not found: {cmd[0]}")
        return -1, "", "not found"


def ensure_outdir(path):
    os.makedirs(path, exist_ok=True)
    return path


# ---------------------------------------------------------------------------
# feroxbuster - directory/file brute force on the target
# ---------------------------------------------------------------------------

def run_feroxbuster(base_url, wordlist, extensions, outdir, threads, depth, timeout):
    if not which("feroxbuster"):
        print("[!] feroxbuster not found in PATH, skipping directory scan.")
        return []
    raw_path = os.path.join(outdir, "feroxbuster_raw.ndjson")
    cmd = [
        "feroxbuster",
        "-u", base_url,
        "-w", wordlist,
        "-x", extensions,
        "-t", str(threads),
        "-d", str(depth),
        "--json",
        "-q",
        "-k",  # don't fail on self-signed certs, common in labs
    ]
    rc, out, err = run(cmd, timeout=timeout)
    with open(raw_path, "w") as f:
        f.write(out or "")

    entries = []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("type") != "response":
            continue
        url = obj.get("url", "")
        status = obj.get("status")
        length = obj.get("content_length", obj.get("line_count", ""))
        headers = obj.get("headers", {}) or {}
        location = headers.get("location") or headers.get("Location")

        # Heuristic: directory vs file
        kind = "FILE"
        if url.endswith("/"):
            kind = "DIR"
        elif location and (location.rstrip("/") == url.rstrip("/") + "" and location.endswith("/")):
            kind = "DIR"
        elif status in (301, 302, 307, 308) and location and location.rstrip("/").endswith(url.rstrip("/").split("/")[-1]):
            kind = "DIR?"

        entries.append({
            "url": url,
            "status": status,
            "length": length,
            "kind": kind,
        })
    return entries


# ---------------------------------------------------------------------------
# ffuf - subdomain enumeration via HTTP Host-header fuzzing
# ---------------------------------------------------------------------------

def run_ffuf_subdomains(domain, scheme, wordlist, outdir, threads, timeout):
    if not which("ffuf"):
        print("[!] ffuf not found in PATH, skipping ffuf subdomain scan.")
        return []
    out_json = os.path.join(outdir, "ffuf_subdomains.json")
    url = f"{scheme}://FUZZ.{domain}"
    cmd = [
        "ffuf",
        "-w", wordlist,
        "-u", url,
        "-mc", "all",
        "-ac",          # auto-calibrate: filters wildcard/catch-all false positives
        "-of", "json",
        "-o", out_json,
        "-t", str(threads),
        "-s",
    ]
    run(cmd, timeout=timeout)

    results = []
    if os.path.exists(out_json):
        try:
            with open(out_json) as f:
                data = json.load(f)
            for r in data.get("results", []):
                sub = r.get("input", {}).get("FUZZ", "")
                results.append({
                    "subdomain": f"{sub}.{domain}" if sub else r.get("url", ""),
                    "status": r.get("status"),
                    "length": r.get("length"),
                    "source": "ffuf",
                })
        except (json.JSONDecodeError, OSError):
            print("[!] Could not parse ffuf JSON output.")
    return results


# ---------------------------------------------------------------------------
# gobuster dns - subdomain enumeration via direct DNS resolution
# ---------------------------------------------------------------------------

GOBUSTER_DNS_RE = re.compile(r"Found:\s+(\S+?)\.?(?:\s+\[([^\]]+)\])?\s*$")


def run_gobuster_dns(domain, wordlist, outdir, threads, timeout):
    if not which("gobuster"):
        print("[!] gobuster not found in PATH, skipping gobuster DNS scan.")
        return []
    raw_path = os.path.join(outdir, "gobuster_dns_raw.txt")
    cmd = [
        "gobuster", "dns",
        "-d", domain,
        "-w", wordlist,
        "-t", str(threads),
        "-i",   # show IPs where resolvable
        "-q",
    ]
    rc, out, err = run(cmd, timeout=timeout)
    with open(raw_path, "w") as f:
        f.write(out or "")
        if err:
            f.write("\n--- stderr ---\n" + err)

    results = []
    for line in (out or "").splitlines():
        m = GOBUSTER_DNS_RE.search(line.strip())
        if m:
            sub = m.group(1)
            ip = m.group(2) or ""
            results.append({"subdomain": sub, "ip": ip, "source": "gobuster"})
    return results


# ---------------------------------------------------------------------------
# Technology / CMS fingerprinting
# ---------------------------------------------------------------------------

def fetch_homepage(base_url, timeout=10):
    """Return (headers dict, body text) or (None, None) if unavailable."""
    if not HAVE_REQUESTS:
        return None, None
    try:
        resp = requests.get(base_url, timeout=timeout, verify=False, allow_redirects=True)
        return dict(resp.headers), resp.text
    except requests.RequestException:
        return None, None


def detect_technology(base_url, dir_entries):
    paths_lower = [e["url"].lower() for e in dir_entries]
    scores = {}
    for tech, sigs in CMS_SIGNATURES.items():
        count = sum(1 for sig in sigs if any(sig in p for p in paths_lower))
        if count:
            scores[tech] = count

    headers, body = fetch_homepage(base_url)
    header_hits = []
    if headers:
        server = headers.get("Server", "")
        powered = headers.get("X-Powered-By", "")
        if server:
            header_hits.append(f"Server: {server}")
        if powered:
            header_hits.append(f"X-Powered-By: {powered}")
        combined = f"{server} {powered}".lower()
        for tech in CMS_SIGNATURES:
            if tech.lower() in combined:
                scores[tech] = scores.get(tech, 0) + 2

    if body:
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.IGNORECASE)
        if m:
            gen = m.group(1)
            header_hits.append(f"generator meta: {gen}")
            gen_lower = gen.lower()
            for tech in CMS_SIGNATURES:
                if tech.lower() in gen_lower:
                    scores[tech] = scores.get(tech, 0) + 3

    if scores:
        best = max(scores.items(), key=lambda kv: kv[1])
        verdict = best[0]
    else:
        verdict = "Custom / Unidentified"

    return verdict, scores, header_hits


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def print_dir_table(entries):
    if not entries:
        print("  No directory/file findings.")
        return
    headers = ["Status", "Kind", "Length", "URL"]
    rows = []
    for e in sorted(entries, key=lambda x: (x["status"] is None, x["status"] or 0)):
        color, label = colorize_status(e["status"])
        rows.append([f"{color}{label}{RESET}", e["kind"], str(e["length"]), e["url"]])

    widths = [max(visible_len(str(r[i])) for r in ([headers] + rows)) for i in range(len(headers))]
    header_row = " | ".join(pad(h, widths[i]) for i, h in enumerate(headers))
    print(header_row)
    print("-+-".join("-" * w for w in widths))
    for r in rows:
        print(" | ".join(pad(str(c), widths[i]) for i, c in enumerate(r)))


def print_golden_findings(subdomains):
    print(f"\n{MAGENTA}{BOLD} GOLDEN FINDINGS - SUBDOMAINS{RESET}")
    if not subdomains:
        print("  None found.")
        return
    headers = ["Subdomain", "Status/IP", "Source(s)"]
    rows = []
    for s in subdomains:
        info = s.get("status")
        if info is None:
            info = s.get("ip", "")
        rows.append([s["subdomain"], str(info), ", ".join(sorted(s["sources"]))])

    widths = [max(visible_len(str(r[i])) for r in ([headers] + rows)) for i in range(len(headers))]
    header_row = " | ".join(pad(h, widths[i]) for i, h in enumerate(headers))
    print(f"{MAGENTA}{header_row}{RESET}")
    print("-+-".join("-" * w for w in widths))
    for r in rows:
        print(f"{MAGENTA}" + " | ".join(pad(str(c), widths[i]) for i, c in enumerate(r)) + RESET)


def merge_subdomains(ffuf_results, gobuster_results):
    merged = {}
    for r in ffuf_results:
        key = r["subdomain"].rstrip(".")
        merged.setdefault(key, {"subdomain": key, "status": r.get("status"), "sources": set()})
        merged[key]["sources"].add("ffuf")
        merged[key]["status"] = r.get("status")
    for r in gobuster_results:
        key = r["subdomain"].rstrip(".")
        merged.setdefault(key, {"subdomain": key, "ip": r.get("ip"), "sources": set()})
        merged[key]["sources"].add("gobuster")
        if r.get("ip"):
            merged[key]["ip"] = r.get("ip")
    return list(merged.values())


def save_reports(outdir, dir_entries, subdomains, tech_verdict, tech_scores, header_hits):
    csv_path = os.path.join(outdir, "directories.csv")
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Status", "Kind", "Length", "URL"])
        for e in dir_entries:
            writer.writerow([e["status"], e["kind"], e["length"], e["url"]])

    sub_csv_path = os.path.join(outdir, "subdomains.csv")
    with open(sub_csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Subdomain", "Status", "IP", "Sources"])
        for s in subdomains:
            writer.writerow([s["subdomain"], s.get("status", ""), s.get("ip", ""), ",".join(sorted(s["sources"]))])

    json_path = os.path.join(outdir, "report.json")
    with open(json_path, "w") as f:
        json.dump({
            "directories": dir_entries,
            "subdomains": [
                {**s, "sources": sorted(s["sources"])} for s in subdomains
            ],
            "technology": {
                "verdict": tech_verdict,
                "scores": tech_scores,
                "evidence": header_hits,
            },
        }, f, indent=2)

    return csv_path, sub_csv_path, json_path


def print_summary(dir_entries, subdomains, tech_verdict, tech_scores, header_hits, elapsed):
    green = sum(1 for e in dir_entries if colorize_status(e["status"])[0] == GREEN)
    red = sum(1 for e in dir_entries if colorize_status(e["status"])[0] == RED)
    yellow = sum(1 for e in dir_entries if colorize_status(e["status"])[0] == YELLOW)
    dirs = sum(1 for e in dir_entries if e["kind"].startswith("DIR"))
    files = sum(1 for e in dir_entries if e["kind"] == "FILE")

    print("\n" + "=" * 72)
    print(f"{BOLD} SUMMARY{RESET}")
    print("=" * 72)
    print(f" Scan duration        : {elapsed}")
    print(f" Total paths found    : {len(dir_entries)}  ({dirs} directories, {files} files)")
    print(f"   {GREEN}Found (2xx/3xx){RESET}     : {green}")
    print(f"   {YELLOW}Needs review (other){RESET} : {yellow}")
    print(f"   {RED}Not found (404){RESET}       : {red}")
    print(f" Subdomains discovered : {len(subdomains)}")
    print(f"\n {BOLD}Technology fingerprint:{RESET} {tech_verdict}")
    if tech_scores:
        ranked = sorted(tech_scores.items(), key=lambda kv: kv[1], reverse=True)
        print("   Signal scores -> " + ", ".join(f"{t}:{s}" for t, s in ranked))
    if header_hits:
        print("   Evidence -> " + "; ".join(header_hits))
    print("=" * 72 + "\n")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Practical web enumeration tool (feroxbuster + ffuf + gobuster dns) for authorized lab use."
    )
    parser.add_argument("-t", "--target", required=True, help="Target base URL, e.g. https://target.tld")
    parser.add_argument("-o", "--outdir", default=None, help="Output directory")
    parser.add_argument("--wordlist-size", choices=["medium", "large"], default="medium",
                         help="raft-medium or raft-large directory wordlist (default: medium)")
    parser.add_argument("--dir-wordlist", default=None, help="Override: custom directory wordlist path")
    parser.add_argument("--sub-wordlist", default=DEFAULT_SUB_WORDLIST, help="Subdomain wordlist path")
    parser.add_argument("--extensions", default="php,html,txt,js,bak,zip,old,config,xml,json",
                         help="Comma-separated extensions for feroxbuster")
    parser.add_argument("--threads", type=int, default=50, help="Threads for all tools (default: 50)")
    parser.add_argument("--depth", type=int, default=2, help="feroxbuster recursion depth (default: 2)")
    parser.add_argument("--timeout", type=int, default=1800, help="Per-tool timeout in seconds (default: 1800)")
    parser.add_argument("--skip-feroxbuster", action="store_true")
    parser.add_argument("--skip-ffuf", action="store_true")
    parser.add_argument("--skip-gobuster", action="store_true")
    args = parser.parse_args()

    if HAVE_REQUESTS:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    else:
        print("[!] 'requests' library not found - technology fingerprinting will rely on discovered paths only.")
        print("    Install with: pip install requests")

    parsed = urlparse(args.target)
    scheme = parsed.scheme or "http"
    domain = parsed.netloc or parsed.path  # handles target passed without scheme
    base_url = f"{scheme}://{domain}"

    start = datetime.now()
    outdir = args.outdir or f"webrecon_{domain.replace(':', '_')}_{start.strftime('%Y%m%d_%H%M%S')}"
    ensure_outdir(outdir)
    print(f"[*] Target     : {base_url}")
    print(f"[*] Domain     : {domain}")
    print(f"[*] Output dir : {outdir}")

    dir_wordlist = args.dir_wordlist or DEFAULT_DIR_WORDLISTS[args.wordlist_size]
    if not args.skip_feroxbuster and not os.path.exists(dir_wordlist):
        print(f"[!] Directory wordlist not found: {dir_wordlist}")
        print("    Pass --dir-wordlist /path/to/list.txt")
        sys.exit(1)
    if (not args.skip_ffuf or not args.skip_gobuster) and not os.path.exists(args.sub_wordlist):
        print(f"[!] Subdomain wordlist not found: {args.sub_wordlist}")
        print("    Pass --sub-wordlist /path/to/list.txt")
        sys.exit(1)

    # --- Directory/file brute force ---
    dir_entries = []
    if not args.skip_feroxbuster:
        print(f"\n[*] Starting feroxbuster ({args.wordlist_size} wordlist)...")
        dir_entries = run_feroxbuster(base_url, dir_wordlist, args.extensions, outdir,
                                       args.threads, args.depth, args.timeout)
        print(f"[+] feroxbuster found {len(dir_entries)} paths.")
    else:
        print("[*] Skipping feroxbuster.")

    # --- Subdomain enumeration ---
    ffuf_results = []
    if not args.skip_ffuf:
        print("\n[*] Starting ffuf subdomain enumeration (Host-header fuzzing)...")
        ffuf_results = run_ffuf_subdomains(domain, scheme, args.sub_wordlist, outdir, args.threads, args.timeout)
        print(f"[+] ffuf found {len(ffuf_results)} candidate subdomain(s).")
    else:
        print("[*] Skipping ffuf.")

    gobuster_results = []
    if not args.skip_gobuster:
        print("\n[*] Starting gobuster DNS subdomain enumeration...")
        gobuster_results = run_gobuster_dns(domain, args.sub_wordlist, outdir, args.threads, args.timeout)
        print(f"[+] gobuster found {len(gobuster_results)} resolvable subdomain(s).")
    else:
        print("[*] Skipping gobuster.")

    subdomains = merge_subdomains(ffuf_results, gobuster_results)

    # --- Technology fingerprinting ---
    print("\n[*] Fingerprinting web technology...")
    tech_verdict, tech_scores, header_hits = detect_technology(base_url, dir_entries)

    # --- Output ---
    print("\n" + "=" * 72)
    print(f" DIRECTORY / FILE FINDINGS - {base_url}")
    print("=" * 72)
    print_dir_table(dir_entries)

    print_golden_findings(subdomains)

    elapsed = datetime.now() - start
    print_summary(dir_entries, subdomains, tech_verdict, tech_scores, header_hits, elapsed)

    csv_path, sub_csv_path, json_path = save_reports(outdir, dir_entries, subdomains,
                                                       tech_verdict, tech_scores, header_hits)
    print(f"[+] Reports saved to:\n    {csv_path}\n    {sub_csv_path}\n    {json_path}")


if __name__ == "__main__":
    main()
