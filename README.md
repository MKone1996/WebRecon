# WebRecon

Validated web enumeration for **authorized** targets only (your own lab, CTF, bug-bounty scope, or a
written pentest scope). It orchestrates feroxbuster, ffuf and gobuster, then *re-checks every hit*
so the report contains evidence, not raw tool noise.

```
 _       __     __    ____
| |     / /__  / /_  / __ \___  _________  ____
| | /| / / _ \/ __ \/ /_/ / _ \/ ___/ __ \/ __ \
| |/ |/ /  __/ /_/ / _, _/  __/ /__/ /_/ / / / /
|__/|__/\___/_.___/_/ |_|\___/\___/\____/_/ /_/
```

## How it works

| Stage | What happens |
|---|---|
| Tool check | Verifies feroxbuster / ffuf / gobuster / dig / whatweb and offers to install what's missing; downloads the needed SecLists files if SecLists isn't installed. |
| Calibration | Requests random non-existent paths to learn the site's "not found" behaviour (real 404, soft-404, catch-all redirect, SPA). |
| Content discovery | feroxbuster (recursive). **Every hit is re-requested** and compared with the baseline: soft-404s, unstable hits and 404s are rejected. |
| Exposure checks | Probes `/.git/HEAD`, `/.env`, backups, phpinfo, directory listings, `robots.txt` (+ the paths it lists), actuator, swagger, etc. A finding needs **content proof** (e.g. `ref: refs/` in `.git/HEAD`); a bare 200 never counts. |
| Subdomains | **gobuster dns** (resolver based) and **ffuf vhost** (`Host: FUZZ.domain`, a genuinely different technique). Wildcard DNS is detected; each candidate is DNS-resolved and vhost-checked against a baseline. |
| DNS recon | NS / MX / TXT and a zone-transfer attempt (needs `dig`). |
| Fingerprint | Scored technology detection (headers, cookies, markup) **verified by active probes** (wp-login.php, /administrator/, Tomcat manager, ...). Unverified weak signals fall back to "Custom / Unidentified". |
| Hygiene | Missing security headers, version disclosure, cookie flags, TLS certificate validity. |

Subdomain confidence: **confirmed** = resolves in DNS (non-wildcard IP), **probable** = distinct vhost
response but no DNS record (add to your hosts file), rejected = wildcard/catch-all noise (kept in
`report.json` for audit).

## Install & run

No Python dependencies (standard library only, Python 3.8+).

```bash
python3 webrecon.py --check-tools
python3 webrecon.py -t https://target.tld                 # prompts to install tools/wordlists if needed
python3 webrecon.py -t https://target.tld --auto-install -y
```

## Usage

```bash
python3 webrecon.py -t https://target.tld --wordlist-size large --threads 100
python3 webrecon.py -t http://10.10.10.5 --domain target.htb          # IP target: give the domain for vhost/sub enum
python3 webrecon.py -t https://target.tld --skip-ffuf --skip-gobuster # directories only
python3 webrecon.py -t https://target.tld --skip-feroxbuster          # subdomains only
python3 webrecon.py -t https://target.tld -H "Authorization: Bearer X" --cookie "sid=abc" --proxy http://127.0.0.1:8080
python3 webrecon.py -t https://target.tld --rate-limit 50 --whatweb
```

| Option | Purpose |
|---|---|
| `-t` | Target URL (`https://host`, `http://ip:port`, may include a base path) |
| `--domain` | Base domain for subdomain/vhost enumeration (required when `-t` is an IP) |
| `--dir-wordlist`, `--sub-wordlist`, `--wordlist-size` | Wordlists (SecLists auto-located or downloaded) |
| `--extensions`, `--threads`, `--depth`, `--rate-limit`, `--timeout` | Scan tuning |
| `-H`, `--cookie`, `--user-agent`, `--proxy` | Authenticated scans / Burp / ZAP |
| `--resolver host[:port]` | Custom DNS resolver for subdomain work |
| `--no-validate`, `--max-validate N` | Control the validation stage (leave it on) |
| `--whatweb` | Add whatweb to the fingerprint |
| `--check-tools`, `--auto-install`, `--no-install` | Tool/wordlist management |
| `-y` | Confirm authorization non-interactively |

## Output

```
webrecon_<target>_<timestamp>/
├── summary.md        # validated summary: baseline, counts, tech, findings, paths, subdomains, next steps
├── report.json       # everything incl. rejected hits with the reason (audit trail)
├── directories.csv   # validated paths (status, kind, length, title)
├── subdomains.csv    # kept subdomains with IPs, HTTP result, sources, confidence
├── findings.csv
└── feroxbuster_raw.ndjson  ffuf_vhosts.json  gobuster_dns_raw.txt  whatweb.json
```

Console colours: green = 2xx/3xx, yellow = 401/403/5xx (worth a manual look), red = 404.

## Notes

- Only test targets you own or are explicitly authorized to test.
- feroxbuster 2.x needs `--output`/`--silent` with `--json`; this version handles that for you.
- A "validated" path means it was re-requested and differs from the not-found baseline, not that it is exploitable.
