# webrecon.py

Practical web enumeration tool for lab / CTF / bug bounty use. Only run this
against targets you own or are explicitly authorized to test.

## Tool roles (deliberately non-overlapping)

| Tool        | Purpose                                                             |
|-------------|----------------------------------------------------------------------|
| feroxbuster | Recursive directory/file brute-forcing on the target (raft wordlist) |
| ffuf        | Subdomain enumeration via HTTP Host-header fuzzing, auto-calibrated against wildcard vhosts |
| gobuster    | Subdomain enumeration via **DNS mode** (direct resolver lookups) — a different technique from ffuf, so it catches different results |

If you actually wanted gobuster doing directory busting instead of DNS subdomain
enumeration, that's a quick change — ask and I'll adjust it.

## Output

- **Directory/file table**, color-coded:
  - 🟩 Green = 2xx / 3xx (found)
  - 🟥 Red = 404 (not found)
  - 🟨 Yellow = anything else (401/403/500/503/etc. — worth a manual look)
  - Each row also shows a `Kind` column: `DIR`, `FILE`, or `DIR?` (uncertain —
    inferred from trailing slash / redirect-to-slash; feroxbuster doesn't
    always make this unambiguous, so treat `DIR?` as "check manually")
- **Golden findings**: discovered subdomains, shown separately and in magenta,
  deduped across ffuf + gobuster with their source(s) noted.
- **Technology fingerprint**: WordPress / Joomla / Drupal / Jenkins / Tomcat /
  phpMyAdmin / Magento / Laravel / Django / GitLab / "Custom / Unidentified",
  based on signature paths found by feroxbuster plus homepage headers and the
  `<meta name="generator">` tag (requires `requests`, degrades gracefully
  without it).
- **Reports saved**: `directories.csv`, `subdomains.csv`, `report.json`, plus
  raw tool output (`feroxbuster_raw.ndjson`, `ffuf_subdomains.json`,
  `gobuster_dns_raw.txt`).

## Requirements

- `feroxbuster`, `ffuf`, `gobuster` — all in PATH
- SecLists recommended at `/usr/share/seclists` (default paths below), or pass
  your own wordlists
- `pip install -r requirements.txt` (just `requests`, for tech fingerprinting
  via homepage fetch; the rest of the tool works without it)

### Default wordlists

- Directory (medium): `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
- Directory (large): `/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt`
- Subdomains: `/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt`

Override any of these with `--dir-wordlist` / `--sub-wordlist` if your install
path differs or you want a different list entirely.

## Usage

```bash
# Basic run, medium wordlist
python3 webrecon.py -t https://target.tld

# Large wordlist, more threads
python3 webrecon.py -t https://target.tld --wordlist-size large --threads 100

# Custom wordlists
python3 webrecon.py -t https://target.tld \
    --dir-wordlist /path/to/my-dirs.txt \
    --sub-wordlist /path/to/my-subs.txt

# Directory busting only (skip subdomain enum)
python3 webrecon.py -t https://target.tld --skip-ffuf --skip-gobuster

# Subdomain enum only (skip feroxbuster)
python3 webrecon.py -t https://target.tld --skip-feroxbuster
```

## Notes / tuning

- `ffuf -ac` (auto-calibration) filters out wildcard-DNS false positives
  automatically — if a target has `*.domain.tld` resolving to a catch-all
  page, ffuf detects and filters that pattern instead of reporting every
  single fuzzed word as a "found" subdomain.
- `gobuster dns` only reports subdomains that **actually resolve**, so it
  won't find Host-header-only internal vhosts that ffuf's HTTP-based
  approach can catch (and vice versa — ffuf needs the vhost to actually
  respond over HTTP, while gobuster just needs DNS to resolve).
- The `Kind` (DIR/FILE) heuristic is based on trailing slashes and redirect
  targets; it's a best-effort signal, not a guarantee — feroxbuster's own
  recursion already re-scans anything it treats as a directory, so deeper
  hidden content under a `DIR` entry should already show up as its own rows.
- Technology detection is signature + header + meta-tag based, scored per
  CMS; ties or low signal fall back to "Custom / Unidentified" rather than
  guessing.
- Add more CMS signatures by editing the `CMS_SIGNATURES` dict near the top
  of the script.
