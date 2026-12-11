#!/usr/bin/env python3
"""
webrecon.py - Web enumeration framework for AUTHORIZED testing only
(your own lab, CTF, bug-bounty scope, or a written pentest scope).

Pipeline
  1. Tool check       : verifies feroxbuster / ffuf / gobuster (+ optional dig, whatweb) and
                        offers to install what is missing; downloads wordlists if no SecLists.
  2. Calibration      : probes random non-existent paths to learn how the target answers
                        "not found" (real 404, soft-404, catch-all redirect, SPA index page).
  3. Content discovery: feroxbuster (recursive dirs/files) -> every hit is RE-REQUESTED and
                        compared with the calibration baseline. Soft-404s, unstable hits and
                        404s are rejected; only validated paths are reported.
  4. Common exposures : validated probes for /.git/HEAD, /.env, backups, phpinfo, directory
                        listings, robots.txt, actuator/swagger, etc. A finding needs content
                        proof (e.g. 'ref:' in .git/HEAD), a bare 200 is never enough.
  5. Subdomains       : gobuster dns (resolver based) + ffuf vhost fuzzing (Host header based).
                        Wildcard DNS is detected; every candidate is DNS-resolved and HTTP
                        vhost-checked against a baseline, then labelled confirmed / probable.
  6. DNS recon        : NS/MX/TXT and a zone-transfer attempt (needs dig).
  7. Fingerprinting   : scored technology detection (headers, cookies, markup) VERIFIED with
                        active probes (wp-login.php, /administrator/, Tomcat manager, ...).
  8. Hygiene checks   : security headers, cookie flags, TLS certificate validity.
  9. Reports          : console summary + summary.md, report.json, directories.csv,
                        subdomains.csv, findings.csv, raw tool output.

Usage
  python3 webrecon.py -t https://target.tld
  python3 webrecon.py -t http://10.10.10.5 --domain target.htb       # vhost / sub enum on an IP
  python3 webrecon.py -t https://target.tld --wordlist-size large --threads 100
  python3 webrecon.py -t https://target.tld --skip-ffuf --skip-gobuster
  python3 webrecon.py -t https://target.tld -H "Authorization: Bearer X" --proxy http://127.0.0.1:8080
  python3 webrecon.py --check-tools
  python3 webrecon.py -t https://target.tld --auto-install -y
"""

import argparse
import base64
import concurrent.futures
import csv
import hashlib
import ipaddress
import json
import os
import platform
import random
import re
import shutil
import socket
import ssl
import stat
import string
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime

VERSION = "2.0"
AUTHOR = "MKone1996"

for _p in (os.path.expanduser("~/.local/bin"), os.path.expanduser("~/go/bin"),
           os.path.expanduser("~/.cargo/bin")):
    if os.path.isdir(_p) and _p not in os.environ.get("PATH", ""):
        os.environ["PATH"] = _p + os.pathsep + os.environ.get("PATH", "")


# ---------------------------------------------------------------------------
# Colours / logging / banner
# ---------------------------------------------------------------------------

class C:
    RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = BOLD = DIM = RESET = ""

    @classmethod
    def enable(cls):
        cls.RED, cls.GREEN, cls.YELLOW = "\033[91m", "\033[92m", "\033[93m"
        cls.BLUE, cls.MAGENTA, cls.CYAN = "\033[94m", "\033[95m", "\033[96m"
        cls.BOLD, cls.DIM, cls.RESET = "\033[1m", "\033[2m", "\033[0m"


ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def vlen(s):
    return len(ANSI_RE.sub("", s))


def pad(s, w):
    return s + " " * max(0, w - vlen(s))


def info(m):
    print(f"{C.CYAN}[*]{C.RESET} {m}")


def ok(m):
    print(f"{C.GREEN}[+]{C.RESET} {m}")


def warn(m):
    print(f"{C.YELLOW}[!]{C.RESET} {m}")


def err(m):
    print(f"{C.RED}[-]{C.RESET} {m}")


BANNER = r"""
 _       __     __    ____
| |     / /__  / /_  / __ \___  _________  ____
| | /| / / _ \/ __ \/ /_/ / _ \/ ___/ __ \/ __ \
| |/ |/ /  __/ /_/ / _, _/  __/ /__/ /_/ / / / /
|__/|__/\___/_.___/_/ |_|\___/\___/\____/_/ /_/
"""


def print_banner():
    print(C.MAGENTA + C.BOLD + BANNER + C.RESET)
    print(f"  {C.BOLD}Web Recon & Enumeration Framework{C.RESET}  v{VERSION}   {C.DIM}by {AUTHOR}{C.RESET}")
    print(f"  {C.DIM}calibrate -> discover -> validate -> fingerprint -> report{C.RESET}")
    print(f"  {C.YELLOW}Authorized targets only. You are responsible for your scope.{C.RESET}\n")


# ---------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------

CMD_LOG = []


def which(t):
    return shutil.which(t)


def run(cmd, timeout=None, quiet=False):
    CMD_LOG.append(" ".join(cmd))
    if not quiet:
        info(f"Running: {C.DIM}{' '.join(cmd)}{C.RESET}")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        warn(f"Timed out after {timeout}s: {cmd[0]} (partial results are still used)")
        out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return -1, out, "timeout"
    except FileNotFoundError:
        err(f"Tool not found: {cmd[0]}")
        return -1, "", "not found"


def run_live(cmd):
    CMD_LOG.append(" ".join(cmd))
    print(f"{C.DIM}    $ {' '.join(cmd)}{C.RESET}")
    try:
        return subprocess.call(cmd)
    except FileNotFoundError:
        return 127


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


# ---------------------------------------------------------------------------
# Tool + wordlist installer
# ---------------------------------------------------------------------------

TOOLS = {
    "feroxbuster": {
        "kind": "required", "why": "recursive directory/file discovery",
        "pkg": {"apt-get": "feroxbuster", "brew": "feroxbuster", "pacman": "feroxbuster"},
        "release": {"url": "https://github.com/epi052/feroxbuster/releases/latest/download/"
                           "x86_64-linux-feroxbuster.tar.gz", "binary": "feroxbuster"},
        "cargo": "feroxbuster",
    },
    "ffuf": {
        "kind": "recommended", "why": "vhost (Host header) subdomain fuzzing",
        "pkg": {"apt-get": "ffuf", "brew": "ffuf", "pacman": "ffuf"},
        "go": "github.com/ffuf/ffuf/v2@latest",
    },
    "gobuster": {
        "kind": "recommended", "why": "DNS-mode subdomain enumeration",
        "pkg": {"apt-get": "gobuster", "brew": "gobuster", "pacman": "gobuster"},
        "go": "github.com/OJ/gobuster/v3@latest",
    },
    "dig": {
        "kind": "recommended", "why": "DNS validation, wildcard detection, zone-transfer test",
        "pkg": {"apt-get": "dnsutils", "dnf": "bind-utils", "yum": "bind-utils", "pacman": "bind",
                "apk": "bind-tools", "brew": "bind", "zypper": "bind-utils"},
    },
    "whatweb": {
        "kind": "optional", "why": "extra technology fingerprinting (--whatweb)",
        "pkg": {"apt-get": "whatweb", "brew": "whatweb"},
    },
}

WORDLIST_URLS = {
    "raft-medium-directories.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
                                   "Discovery/Web-Content/raft-medium-directories.txt",
    "raft-large-directories.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
                                  "Discovery/Web-Content/raft-large-directories.txt",
    "subdomains-top1million-5000.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
                                       "Discovery/DNS/subdomains-top1million-5000.txt",
}
WORDLIST_SUBDIR = {"raft-medium-directories.txt": "Discovery/Web-Content",
                   "raft-large-directories.txt": "Discovery/Web-Content",
                   "subdomains-top1million-5000.txt": "Discovery/DNS"}
SECLISTS_ROOTS = ["/usr/share/seclists", "/usr/share/wordlists/seclists", "/opt/SecLists",
                  "/opt/seclists", os.path.expanduser("~/SecLists"), "/usr/local/share/SecLists",
                  "/opt/homebrew/share/seclists", "/usr/local/share/seclists"]
CACHE_DIR = os.path.expanduser("~/.cache/webrecon/wordlists")


def detect_pkg_manager():
    for pm in ("apt-get", "dnf", "yum", "pacman", "apk", "zypper", "brew"):
        if which(pm):
            return pm
    return None


def _sudo():
    return [] if (is_root() or platform.system() == "Darwin" or not which("sudo")) else ["sudo"]


def _pkg_cmds(pm, pkg):
    s = [] if pm == "brew" else _sudo()
    return {
        "apt-get": ([s + ["apt-get", "install", "-y", pkg]], [s + ["apt-get", "update"]]),
        "dnf": ([s + ["dnf", "install", "-y", pkg]], []),
        "yum": ([s + ["yum", "install", "-y", pkg]], []),
        "pacman": ([s + ["pacman", "-S", "--noconfirm", pkg]], []),
        "apk": ([s + ["apk", "add", pkg]], []),
        "zypper": ([s + ["zypper", "--non-interactive", "install", pkg]], []),
        "brew": ([["brew", "install", pkg]], []),
    }.get(pm, ([], []))


def _download(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "webrecon-installer"})
    with urllib.request.urlopen(req, timeout=180) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f)


def _install_release(spec):
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        return False
    dest_dir = os.path.expanduser("~/.local/bin")
    os.makedirs(dest_dir, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        archive = os.path.join(tmp, "dl")
        info(f"Downloading {spec['url']}")
        try:
            _download(spec["url"], archive)
        except Exception as e:  # noqa: BLE001
            warn(f"Download failed: {e}")
            return False
        current = archive
        for layer in range(3):
            out = os.path.join(tmp, f"layer{layer}")
            if zipfile.is_zipfile(current):
                with zipfile.ZipFile(current) as z:
                    z.extractall(out)
            elif tarfile.is_tarfile(current):
                with tarfile.open(current) as t:
                    t.extractall(out)
            else:
                break
            files = [os.path.join(dp, f) for dp, _, fs in os.walk(out) for f in fs]
            hit = [f for f in files if os.path.basename(f) == spec["binary"]]
            if hit:
                target = os.path.join(dest_dir, spec["binary"])
                shutil.copy2(hit[0], target)
                os.chmod(target, os.stat(target).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                ok(f"Installed {spec['binary']} -> {target}")
                return True
            nxt = [f for f in files if zipfile.is_zipfile(f) or tarfile.is_tarfile(f)]
            if not nxt:
                break
            current = nxt[0]
    return False


def install_tool(name, auto=False):
    spec = TOOLS[name]
    pm = detect_pkg_manager()
    plans = []
    if pm and pm in spec.get("pkg", {}):
        def via_pkg(pm=pm, pkg=spec["pkg"][pm]):
            cmds, pre = _pkg_cmds(pm, pkg)
            for c in cmds:
                if run_live(c) == 0:
                    return True
                for p in pre:
                    run_live(p)
                if run_live(c) == 0:
                    return True
            return False
        plans.append((f"{pm} install {spec['pkg'][pm]}", via_pkg))
    if "release" in spec:
        plans.append(("GitHub release binary -> ~/.local/bin", lambda s=spec["release"]: _install_release(s)))
    if "go" in spec and which("go"):
        plans.append((f"go install {spec['go']}", lambda g=spec["go"]: run_live(["go", "install", g]) == 0))
    if "cargo" in spec and which("cargo"):
        plans.append((f"cargo install {spec['cargo']}",
                      lambda c=spec["cargo"]: run_live(["cargo", "install", c]) == 0))
    if not plans:
        warn(f"No automatic install method for '{name}' on this system.")
        return False
    if not auto:
        print(f"\n  {C.BOLD}{name}{C.RESET} is missing ({spec['why']}). Install methods, tried in order:")
        for i, (d, _) in enumerate(plans, 1):
            print(f"    {i}. {d}")
        try:
            ans = input(f"  Install {name} now? [Y/n] ").strip().lower()
        except EOFError:
            ans = "n"
        if ans not in ("", "y", "yes"):
            return False
    for desc, fn in plans:
        info(f"Trying: {desc}")
        try:
            if fn() and which(name):
                ok(f"{name} installed: {which(name)}")
                return True
        except Exception as e:  # noqa: BLE001
            warn(f"{desc} failed: {e}")
    err(f"Could not install {name}. Install it manually and re-run.")
    return False


def find_wordlist(filename):
    sub = WORDLIST_SUBDIR[filename]
    cands = [os.path.join(r, sub, filename) for r in SECLISTS_ROOTS] + [os.path.join(CACHE_DIR, filename)]
    for c in cands:
        if os.path.isfile(c) and os.path.getsize(c) > 0:
            return c
    return None


def ensure_wordlist(filename, auto, allow_install):
    """Locate a SecLists file, or download just that file into ~/.cache/webrecon/wordlists."""
    p = find_wordlist(filename)
    if p:
        return p
    if not allow_install:
        return None
    if not auto:
        try:
            ans = input(f"\n  Wordlist {filename} not found. Download it from SecLists "
                        f"(single file) to {CACHE_DIR}? [Y/n] ").strip().lower()
        except EOFError:
            ans = "n"
        if ans not in ("", "y", "yes"):
            return None
    os.makedirs(CACHE_DIR, exist_ok=True)
    dest = os.path.join(CACHE_DIR, filename)
    info(f"Downloading {WORDLIST_URLS[filename]}")
    try:
        _download(WORDLIST_URLS[filename], dest)
        ok(f"Saved {dest}")
        return dest
    except Exception as e:  # noqa: BLE001
        warn(f"Wordlist download failed: {e}")
        return None


def print_tool_table():
    print(f"  {C.BOLD}{'Tool':<14}{'Need':<13}{'Status':<10}Path / purpose{C.RESET}")
    for name, spec in TOOLS.items():
        path = which(name)
        st = f"{C.GREEN}found{C.RESET}" if path else f"{C.RED}missing{C.RESET}"
        print(f"  {name:<14}{spec['kind']:<13}{pad(st, 10)}{path or spec['why']}")
    print()


def ensure_tools(args):
    needed = []
    if not args.skip_feroxbuster:
        needed.append("feroxbuster")
    if not args.skip_ffuf:
        needed.append("ffuf")
    if not args.skip_gobuster:
        needed.append("gobuster")
    needed.append("dig")
    if args.whatweb:
        needed.append("whatweb")
    for name in needed:
        if which(name):
            continue
        kind = TOOLS[name]["kind"]
        if args.no_install:
            warn(f"{name} is missing ({kind}) and --no-install was given.")
        else:
            install_tool(name, auto=args.auto_install)
        if not which(name):
            if kind == "required":
                err(f"Required tool '{name}' is not available. Use --skip-{name} or install it.")
                return False
            warn(f"Continuing without {name} ({TOOLS[name]['why']} will be skipped or degraded).")
    return True


# ---------------------------------------------------------------------------
# HTTP client (stdlib only, no redirects, TLS unverified, proxy aware)
# ---------------------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Http:
    def __init__(self, headers=None, proxy=None, timeout=10):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers = [NoRedirect, urllib.request.HTTPSHandler(context=ctx)]
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        self.opener = urllib.request.build_opener(*handlers)
        self.headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) WebRecon/" + VERSION}
        self.headers.update(headers or {})
        self.timeout = timeout

    def get(self, url, extra=None, max_bytes=300000):
        req = urllib.request.Request(url, headers={**self.headers, **(extra or {})})
        try:
            try:
                r = self.opener.open(req, timeout=self.timeout)
            except urllib.error.HTTPError as he:
                r = he
            raw = r.read(max_bytes)
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            cl = hdrs.get("content-length")
            return {"url": url, "status": getattr(r, "status", None) or r.code, "headers": hdrs,
                    "cookies": r.headers.get_all("Set-Cookie") or [], "body": raw,
                    "len": int(cl) if cl and cl.isdigit() else len(raw)}
        except Exception as e:  # noqa: BLE001
            return {"url": url, "error": str(e)[:150]}


def body_text(resp):
    return resp.get("body", b"").decode("utf-8", "replace")


def get_title(text):
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:90] if m else ""


def norm_hash(text):
    return hashlib.md5(re.sub(r"\d+", "0", text.lower()).encode("utf-8", "ignore")).hexdigest()


def rand_token(n=12):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def norm_loc(loc, path):
    p = urllib.parse.urlparse(loc or "")
    q = p.path.rstrip("/")
    return q.replace(path.rstrip("/"), "{P}") if path else q


# ---------------------------------------------------------------------------
# Target model
# ---------------------------------------------------------------------------

class Target:
    def __init__(self, raw, domain_override=None):
        raw = raw.strip()
        p = urllib.parse.urlparse(raw if "://" in raw else "http://" + raw)
        self.scheme = p.scheme or "http"
        self.host = p.hostname or ""
        self.port = p.port
        self.path = p.path.rstrip("/")
        default = 443 if self.scheme == "https" else 80
        netloc = self.host if (self.port in (None, default)) else f"{self.host}:{self.port}"
        if ":" in self.host:   # ipv6
            netloc = f"[{self.host}]" + (f":{self.port}" if self.port not in (None, default) else "")
        self.netloc = netloc
        self.base = f"{self.scheme}://{netloc}{self.path}"
        self.root = f"{self.scheme}://{netloc}"
        try:
            ipaddress.ip_address(self.host)
            self.is_ip = True
        except ValueError:
            self.is_ip = False
        self.domain = domain_override or (None if self.is_ip else self.host)
        self.ip = self.host if self.is_ip else None
        if not self.ip:
            try:
                self.ip = socket.getaddrinfo(self.host, None, socket.AF_INET)[0][4][0]
            except socket.gaierror:
                self.ip = None

    def url(self, path):
        return self.base + ("" if path.startswith("/") else "/") + path


# ---------------------------------------------------------------------------
# DNS helpers
# ---------------------------------------------------------------------------

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def dig_args(resolver):
    if not resolver:
        return []
    host, _, port = resolver.partition(":")
    return [f"@{host}"] + (["-p", port] if port else [])


def dns_lookup(name, resolver=None, rtype="A"):
    """Return list of IPv4 strings. Uses dig when available (honours --resolver)."""
    if which("dig"):
        rc, out, _ = run(["dig", "+short", "+time=3", "+tries=1"] + dig_args(resolver) + [rtype, name],
                         timeout=15, quiet=True)
        return sorted({ln.strip() for ln in (out or "").splitlines() if IPV4_RE.match(ln.strip())})
    if resolver:
        return []
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, None, socket.AF_INET)})
    except socket.gaierror:
        return []


def detect_wildcard_dns(domain, resolver):
    ips = set()
    for _ in range(3):
        ips.update(dns_lookup(f"{rand_token()}.{domain}", resolver))
    return sorted(ips)


def dns_recon(domain, resolver, F):
    """NS / MX / TXT + zone transfer attempt. Needs dig."""
    out = {"ns": [], "mx": [], "txt": [], "axfr": []}
    if not which("dig"):
        return out

    def q(rtype):
        rc, o, _ = run(["dig", "+short", "+time=3", "+tries=1"] + dig_args(resolver) + [rtype, domain],
                       timeout=15, quiet=True)
        return [ln.strip().rstrip(".") if rtype != "TXT" else ln.strip() for ln in o.splitlines() if ln.strip()]

    out["ns"], out["mx"], out["txt"] = q("NS"), q("MX"), q("TXT")
    for ns in out["ns"]:
        rc, o, _ = run(["dig", "+time=5", "+tries=1", f"@{ns}", domain, "AXFR"], timeout=30, quiet=True)
        m = re.search(r";; XFR size:\s*(\d+) records", o or "")
        if m:
            out["axfr"].append({"ns": ns, "records": int(m.group(1))})
            F.add("high", f"DNS zone transfer (AXFR) allowed by {ns}", domain, "-", "dns",
                  f"dig AXFR returned {m.group(1)} records", "confirmed", "dig")
    return out


# ---------------------------------------------------------------------------
# Findings engine
# ---------------------------------------------------------------------------

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONF_RANK = {"confirmed": 0, "probable": 1, "lead": 2, "unconfirmed": 3}


def sev_color(s):
    return {"critical": C.RED + C.BOLD, "high": C.RED, "medium": C.YELLOW, "low": C.BLUE,
            "info": C.DIM}.get(s, "")


class Findings:
    def __init__(self):
        self.items = []

    def add(self, sev, title, where, port, kind, evidence, confidence, source):
        for it in self.items:
            if (it["title"], it["where"]) == (title, where):
                if CONF_RANK.get(confidence, 9) < CONF_RANK.get(it["confidence"], 9):
                    it["confidence"] = confidence
                if evidence not in it["evidence"]:
                    it["evidence"] += " | " + evidence
                return
        self.items.append({"severity": sev, "title": title, "where": where, "kind": kind,
                           "evidence": evidence, "confidence": confidence, "source": source})

    def sorted(self):
        return sorted(self.items, key=lambda f: (SEV_ORDER[f["severity"]], f["where"]))


# ---------------------------------------------------------------------------
# Calibration (learn what "not found" looks like)
# ---------------------------------------------------------------------------

def make_sig(resp, req_path=""):
    text = body_text(resp)
    return {"status": resp.get("status"), "len": resp.get("len", 0), "hash": norm_hash(text),
            "title": get_title(text).lower(),
            "loc": norm_loc(resp.get("headers", {}).get("location", ""), req_path)
            if resp.get("status") in (301, 302, 303, 307, 308) else ""}


def matches_baseline(sig, samples):
    """True if this response looks like the site's generic 'not found' answer."""
    for b in samples:
        if sig["status"] != b["status"]:
            continue
        if sig["status"] in (301, 302, 303, 307, 308):
            if sig["loc"] and sig["loc"] == b["loc"]:
                return True
            continue
        if sig["hash"] == b["hash"]:
            return True
        # near-identical size only counts when the page title is the same too
        # (a 7-byte difference between two tiny pages is NOT evidence of a soft-404)
        tol = max(4, int(0.02 * max(b["len"], 1)))
        if abs(sig["len"] - b["len"]) <= tol and sig["title"] == b["title"]:
            return True
    return False


def calibrate(http, tgt):
    samples = []
    for suffix in ("", ".php", "/", ".txt"):
        path = f"/{rand_token()}{suffix}"
        r = http.get(tgt.url(path))
        if "error" in r:
            continue
        samples.append(make_sig(r, urllib.parse.urlparse(tgt.url(path)).path))
    statuses = sorted({s["status"] for s in samples})
    return samples, statuses


# ---------------------------------------------------------------------------
# feroxbuster
# ---------------------------------------------------------------------------

def run_feroxbuster(tgt, wordlist, args, outdir):
    if not which("feroxbuster"):
        warn("feroxbuster not found - skipping directory scan.")
        return []
    raw = os.path.join(outdir, "feroxbuster_raw.ndjson")
    if os.path.exists(raw):
        os.remove(raw)
    cmd = ["feroxbuster", "-u", tgt.base, "-w", wordlist, "-x", args.extensions,
           "-t", str(args.threads), "-d", str(args.depth), "--json", "--output", raw,
           "-q", "-k", "--no-state", "-a", http_headers(args)["User-Agent"]]
    for h in args.header or []:
        cmd += ["-H", h]
    if args.cookie:
        cmd += ["-b", args.cookie]
    if args.proxy:
        cmd += ["--proxy", args.proxy]
    if args.rate_limit:
        cmd += ["--rate-limit", str(args.rate_limit)]
    run(cmd, timeout=args.timeout)
    entries, seen = [], set()
    if os.path.exists(raw):
        with open(raw, errors="replace") as f:
            for line in f:
                try:
                    o = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if o.get("type") != "response":
                    continue
                url, status = o.get("url", ""), o.get("status")
                key = (url, status)
                if key in seen:
                    continue
                seen.add(key)
                loc = (o.get("headers") or {}).get("location") or (o.get("headers") or {}).get("Location") or ""
                entries.append({"url": url, "status": status, "length": o.get("content_length", ""),
                                "location": loc, "source": "feroxbuster"})
    return entries


def http_headers(args):
    h = {"User-Agent": args.user_agent}
    for x in args.header or []:
        if ":" in x:
            k, v = x.split(":", 1)
            h[k.strip()] = v.strip()
    if args.cookie:
        h["Cookie"] = args.cookie
    return h


# ---------------------------------------------------------------------------
# Validation of discovered paths
# ---------------------------------------------------------------------------

BACKUP_EXT = (".bak", ".old", ".orig", ".zip", ".tar", ".tar.gz", ".tgz", ".gz", ".sql", ".7z", ".rar",
              ".swp", ".save", ".backup", "~")
BINARY_MAGIC = (b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf", b"Rar!", b"SQLite format", b"\x42\x5a\x68")
ADMIN_HINTS = ("admin", "administrator", "login", "signin", "wp-admin", "phpmyadmin", "manager/html",
               "dashboard", "console", "cpanel", "webmin", "jenkins", "grafana", "kibana")
CONFIG_NAMES = ("config.php", "configuration.php", "settings.py", "web.config", "appsettings.json",
                "database.yml", "wp-config.php", "config.json", "config.yml", "config.inc.php")


def kind_of(url, status, location):
    """DIR if the URL ends in '/', or it redirects to itself + '/'; otherwise FILE."""
    if url.endswith("/"):
        return "DIR"
    if status in (301, 302, 307, 308) and location:
        up = urllib.parse.urlparse(url).path.rstrip("/")
        lp = urllib.parse.urlparse(location).path
        if lp == up + "/":
            return "DIR"
    return "FILE"


def validate_entry(http, e, baseline, statuses):
    """Re-request an entry and decide valid / soft-404 / unstable / not-found.
    Returns the entry with 'valid', 'reason', 'final_status', 'ctype', 'title' plus a transient '_body'."""
    e["kind"] = kind_of(e["url"], e["status"], e.get("location", ""))
    if e["status"] == 404:
        e.update(valid=False, reason="404 not found")
        return e
    r = http.get(e["url"])
    if "error" in r:
        e.update(valid=None, reason="validation request failed: " + r["error"])
        return e
    path = urllib.parse.urlparse(e["url"]).path
    sig = make_sig(r, path)
    e.update(final_status=r["status"], final_len=r["len"], ctype=r["headers"].get("content-type", ""),
             title=get_title(body_text(r)), _resp=r)
    if r["status"] != e["status"]:
        e.update(valid=False, reason=f"unstable: ferox saw {e['status']}, recheck saw {r['status']}")
    elif r["status"] == 404:
        e.update(valid=False, reason="404 not found")
    elif path.rstrip("/") != "" and matches_baseline(sig, baseline):   # site root is never "not found"
        e.update(valid=False, reason="soft-404 (matches the site's generic not-found response)")
    else:
        e.update(valid=True, reason="re-requested, differs from baseline")
        e["kind"] = kind_of(e["url"], r["status"], r["headers"].get("location", ""))
    return e


def validate_all(http, entries, baseline, statuses, threads, limit):
    todo = entries[:limit]
    skipped = entries[limit:]
    for e in skipped:
        e.update(valid=None, reason="not validated (over --max-validate limit)", kind=kind_of(e["url"], e["status"], e.get("location", "")))
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        list(ex.map(lambda x: validate_entry(http, x, baseline, statuses), todo))
    return entries


# ---------------------------------------------------------------------------
# Content-proof exposure checks (a bare 200 is never enough)
# ---------------------------------------------------------------------------

COMMON_PROBES = ["/robots.txt", "/sitemap.xml", "/.git/HEAD", "/.git/config", "/.env", "/.svn/entries",
                 "/.DS_Store", "/.htpasswd", "/server-status", "/phpinfo.php", "/info.php",
                 "/.well-known/security.txt", "/crossdomain.xml", "/actuator/health", "/actuator/env",
                 "/swagger.json", "/openapi.json", "/api-docs", "/web.config", "/WEB-INF/web.xml"]


def is_html(ctype, text):
    return "html" in (ctype or "").lower() or bool(re.match(r"\s*<(!doctype|html)", text[:200], re.I))


def analyze_entry(e, F):
    """Create findings from a VALIDATED entry using content proof. Mutates nothing sensitive."""
    r = e.get("_resp")
    if not r or e.get("valid") is not True:
        return
    url, status = e["url"], r["status"]
    path = urllib.parse.urlparse(url).path
    low = path.lower()
    name = low.rsplit("/", 1)[-1]
    text = body_text(r)[:6000]
    ctype = r["headers"].get("content-type", "")
    raw = r.get("body", b"")[:16]
    html = is_html(ctype, text)
    where = url

    if status == 200:
        if low.endswith("/.git/head") and re.match(r"\s*ref:\s*refs/", text):
            F.add("high", "Exposed .git repository (HEAD readable)", where, "-", "web",
                  "HEAD contains a valid 'ref: refs/...' line", "confirmed", "content-proof")
        elif low.endswith("/.git/config") and "[core]" in text:
            F.add("high", "Exposed .git/config", where, "-", "web", "file contains [core] section",
                  "confirmed", "content-proof")
        elif re.search(r"/\.env(\.[\w.-]+)?$", low) and not html:
            kv = re.findall(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", text, re.M)
            if kv:
                F.add("high", "Exposed environment file (.env)", where, "-", "web",
                      f"{len(kv)} KEY=VALUE line(s); content not stored", "confirmed", "content-proof")
        elif low.endswith("/.htpasswd") and re.search(r"^\w[\w.-]*:\S{8,}", text, re.M):
            F.add("high", "Exposed .htpasswd (credential hashes)", where, "-", "web",
                  "user:hash lines present; content not stored", "confirmed", "content-proof")
        elif low.endswith("/.svn/entries") and not html:
            F.add("medium", "Exposed .svn metadata", where, "-", "web", "entries file readable", "probable",
                  "content-proof")
        elif name == ".ds_store" and raw.startswith(b"\x00\x00\x00\x01Bud1"):
            F.add("low", "Exposed .DS_Store (directory metadata)", where, "-", "web", "valid DS_Store magic",
                  "confirmed", "content-proof")
        elif name in ("phpinfo.php", "info.php") or "phpinfo()" in text.lower() or "php version" in text.lower():
            if "php version" in text.lower() and html:
                F.add("medium", "phpinfo() page exposed", where, "-", "web",
                      "page shows 'PHP Version' table", "confirmed", "content-proof")
        elif "server-status" in low and "apache server status" in text.lower():
            F.add("medium", "Apache server-status exposed", where, "-", "web",
                  "'Apache Server Status' page readable", "confirmed", "content-proof")
        elif low.endswith("/web.config") or low.endswith("/web-inf/web.xml"):
            if not html and ("<configuration" in text or "<web-app" in text):
                F.add("high", "Exposed server configuration file", where, "-", "web",
                      "XML configuration readable", "confirmed", "content-proof")
        elif name in CONFIG_NAMES or any(name.startswith(c) and name != c for c in CONFIG_NAMES):
            if not html and len(text) > 0:
                F.add("medium", "Possible exposed configuration/backup file", where, "-", "web",
                      f"200, content-type '{ctype or 'unknown'}', not HTML", "probable", "content-proof")
        elif low.endswith(BACKUP_EXT):
            magic = any(r["body"].startswith(m) for m in BINARY_MAGIC)
            if magic or (not html and r["len"] > 0):
                F.add("medium", "Backup/archive file downloadable", where, "-", "web",
                      ("valid archive magic bytes" if magic else f"non-HTML content ({ctype or 'unknown'})") +
                      f", {r['len']} bytes", "confirmed" if magic else "probable", "content-proof")
        if html and re.search(r"<title>\s*index of\s*/", text, re.I):
            F.add("medium", "Directory listing enabled", where, "-", "web", "'Index of /' page", "confirmed",
                  "content-proof")
        if "/actuator/env" in low and not html and "propertySources" in text:
            F.add("high", "Spring Boot /actuator/env exposed", where, "-", "web",
                  "JSON with propertySources", "confirmed", "content-proof")
        if any(x in low for x in ("swagger.json", "openapi.json", "api-docs")) and not html and \
                re.search(r'"(swagger|openapi)"\s*:', text):
            F.add("info", "API specification exposed", where, "-", "web", "OpenAPI/Swagger JSON", "confirmed",
                  "content-proof")
    if status in (200, 301, 302, 401, 403) and any(h in low for h in ADMIN_HINTS):
        F.add("info", "Admin / login interface present", where, "-", "web",
              f"HTTP {status}" + (f", title '{e['title']}'" if e.get("title") else ""), "probable", "path")


def probe_common(http, tgt, baseline, statuses, existing_urls):
    """Probe well-known sensitive paths independently of the wordlist; return validated entries."""
    cand = []
    for p in COMMON_PROBES:
        url = tgt.url(p)
        if url in existing_urls:
            continue
        cand.append({"url": url, "status": None, "length": "", "location": "", "source": "probe"})

    def one(e):
        r = http.get(e["url"])
        if "error" in r:
            return None
        e["status"] = r["status"]
        e["length"] = r["len"]
        e["location"] = r["headers"].get("location", "")
        return validate_entry(http, e, baseline, statuses)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        res = [x for x in ex.map(one, cand) if x]
    return [x for x in res if x.get("valid") is True and x["status"] in (200, 204, 301, 302, 307, 308, 401, 403)]


def expand_robots(http, tgt, baseline, statuses, entries, F):
    """Parse robots.txt Disallow entries, validate each path, add the live ones."""
    r = http.get(tgt.url("/robots.txt"))
    if "error" in r or r["status"] != 200 or is_html(r["headers"].get("content-type", ""), body_text(r)):
        return []
    paths = []
    for m in re.finditer(r"^\s*(?:Dis)?[Aa]llow:\s*(/\S*)", body_text(r), re.M):
        p = m.group(1).split("*")[0].split("$")[0]
        if p and p != "/" and p not in paths:
            paths.append(p)
    paths = paths[:30]
    if not paths:
        return []
    F.add("info", f"robots.txt lists {len(paths)} path(s)", tgt.url("/robots.txt"), "-", "web",
          ", ".join(paths[:8]) + (" ..." if len(paths) > 8 else ""), "confirmed", "robots")
    have = {e["url"] for e in entries}
    cand = [{"url": tgt.url(p), "status": None, "length": "", "location": "", "source": "robots.txt"}
            for p in paths if tgt.url(p) not in have]

    def one(e):
        rr = http.get(e["url"])
        if "error" in rr:
            return None
        e["status"], e["length"], e["location"] = rr["status"], rr["len"], rr["headers"].get("location", "")
        return validate_entry(http, e, baseline, statuses)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        res = [x for x in ex.map(one, cand) if x]
    return [x for x in res if x.get("valid") is True and x["status"] in (200, 301, 302, 307, 308, 401, 403)]


# ---------------------------------------------------------------------------
# Technology fingerprinting (scored, then verified with active probes)
# ---------------------------------------------------------------------------

TECH_ACTIVE = [
    # (tech, path, validator(resp,text)->evidence or None, weight)
    ("WordPress", "/wp-login.php", lambda r, t: "login page contains user_login" if "user_login" in t else None, 5),
    ("WordPress", "/wp-json/", lambda r, t: "wp-json REST index" if '"namespaces"' in t else None, 4),
    ("Joomla", "/administrator/", lambda r, t: "administrator login mentions Joomla" if "joomla" in t.lower() else None, 5),
    ("Drupal", "/core/misc/drupal.js", lambda r, t: "core/misc/drupal.js served" if r["status"] == 200 and "Drupal" in t else None, 5),
    ("Drupal", "/CHANGELOG.txt", lambda r, t: "CHANGELOG.txt mentions Drupal" if "Drupal" in t[:400] else None, 4),
    ("Tomcat", "/manager/html", lambda r, t: "manager realm in WWW-Authenticate"
     if "tomcat" in r["headers"].get("www-authenticate", "").lower() else None, 5),
    ("phpMyAdmin", "/phpmyadmin/", lambda r, t: "phpMyAdmin login page" if "phpmyadmin" in t.lower() else None, 5),
    ("GitLab", "/users/sign_in", lambda r, t: "GitLab sign-in page" if "gitlab" in t.lower() else None, 5),
    ("Jenkins", "/login", lambda r, t: "Jenkins login page"
     if "jenkins" in t.lower() or "x-jenkins" in r["headers"] else None, 5),
    ("Django", "/admin/login/", lambda r, t: "Django administration login" if "django administration" in t.lower() else None, 5),
    ("Grafana", "/login", lambda r, t: "Grafana login page" if "grafana" in t.lower() else None, 4),
]
COOKIE_TECH = {"phpsessid": "PHP", "jsessionid": "Java", "laravel_session": "Laravel", "csrftoken": "Django",
               "asp.net_sessionid": "ASP.NET", "connect.sid": "Express/Node", "ci_session": "CodeIgniter",
               "wordpress_": "WordPress", "wp-settings": "WordPress"}
HEADER_TECH = [("x-powered-by", r"php", "PHP"), ("x-powered-by", r"express", "Express/Node"),
               ("x-powered-by", r"asp\.net", "ASP.NET"), ("x-aspnet-version", r".", "ASP.NET"),
               ("x-drupal-cache", r".", "Drupal"), ("x-generator", r"drupal", "Drupal"),
               ("x-jenkins", r".", "Jenkins"), ("server", r"apache", "Apache"), ("server", r"nginx", "nginx"),
               ("server", r"iis", "IIS"), ("server", r"tomcat|coyote", "Tomcat"),
               ("server", r"werkzeug|gunicorn|uvicorn", "Python web app")]
BODY_TECH = [(r"/wp-(content|includes)/", "WordPress", 3), (r"joomla!?", "Joomla", 2),
             (r"/sites/(default|all)/(files|modules|themes)", "Drupal", 3), (r"drupal\.settings", "Drupal", 3),
             (r"content=['\"]magento", "Magento", 3), (r"/skin/frontend/", "Magento", 2),
             (r"__next_data__|/_next/static", "Next.js", 3), (r"ng-version=", "Angular", 2),
             (r"data-reactroot|react-dom", "React", 1), (r"csrfmiddlewaretoken", "Django", 2)]


def fingerprint(http, tgt, home, extra_names=None):
    scores, evidence = {}, {}

    def hit(tech, w, ev):
        scores[tech] = scores.get(tech, 0) + w
        evidence.setdefault(tech, []).append(ev)

    if home and "error" not in home:
        h, text = home["headers"], body_text(home)
        for hdr, rx, tech in HEADER_TECH:
            if hdr in h and re.search(rx, h[hdr], re.I):
                hit(tech, 2, f"{hdr}: {h[hdr][:60]}")
        for c in home.get("cookies", []):
            cname = c.split("=", 1)[0].strip().lower()
            for k, tech in COOKIE_TECH.items():
                if cname.startswith(k):
                    hit(tech, 2, f"cookie {cname}")
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', text, re.I)
        if m:
            gen = m.group(1)
            for tech in ("WordPress", "Joomla", "Drupal", "Magento", "Hugo", "Jekyll", "Ghost", "TYPO3"):
                if tech.lower() in gen.lower():
                    hit(tech, 4, f"meta generator: {gen[:60]}")
        low = text.lower()
        for rx, tech, w in BODY_TECH:
            if re.search(rx, low):
                hit(tech, w, f"markup matches /{rx[:30]}/")
    # active verification
    def probe(item):
        tech, path, fn, w = item
        r = http.get(tgt.url(path))
        if "error" in r:
            return None
        ev = fn(r, body_text(r))
        return (tech, w, f"{path}: {ev}") if ev else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for res in ex.map(probe, TECH_ACTIVE):
            if res:
                hit(res[0], res[1], "VERIFIED " + res[2])
    for n in (extra_names or []):
        hit(n, 1, "whatweb")
    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    verified = {t for t, ev in evidence.items() if any(x.startswith("VERIFIED") for x in ev)}
    top = ranked[0] if ranked else None
    cms_like = [(t, s) for t, s in ranked if t in ("WordPress", "Joomla", "Drupal", "Magento", "Jenkins", "Tomcat",
                                                  "phpMyAdmin", "GitLab", "Django", "Grafana")]
    if cms_like and (cms_like[0][1] >= 5 or cms_like[0][0] in verified):
        verdict, conf = cms_like[0][0], ("high" if cms_like[0][0] in verified else "medium")
    elif top and top[1] >= 3:
        verdict, conf = top[0], "medium"
    else:
        verdict, conf = "Custom / Unidentified", "low"
    return {"verdict": verdict, "confidence": conf, "scores": dict(ranked), "evidence": evidence,
            "verified": sorted(verified)}


def run_whatweb(url, outdir):
    if not which("whatweb"):
        return []
    path = os.path.join(outdir, "whatweb.json")
    if os.path.exists(path):
        os.remove(path)
    run(["whatweb", "--color=never", "-q", "-a", "1", f"--log-json={path}", url], timeout=120)
    names = []
    try:
        with open(path) as f:
            for rec in json.load(f):
                names += list(rec.get("plugins", {}).keys())
    except (OSError, json.JSONDecodeError, TypeError):
        pass
    generic = {"HTTPServer", "IP", "Country", "Title", "UncommonHeaders", "Cookies", "HttpOnly", "Email",
               "Script", "HTML5", "Meta-Author", "RedirectLocation", "X-Frame-Options", "X-XSS-Protection",
               "Strict-Transport-Security", "PasswordField", "Frame", "Via-Proxy"}
    return sorted(set(n for n in names if n not in generic))


# ---------------------------------------------------------------------------
# Hygiene checks: headers, cookies, TLS
# ---------------------------------------------------------------------------

def hygiene(tgt, home, F, tech_hits):
    if not home or "error" in home:
        return
    h = home["headers"]
    where = tgt.root
    missing = []
    if tgt.scheme == "https" and "strict-transport-security" not in h:
        missing.append("HSTS")
    if "content-security-policy" not in h:
        missing.append("CSP")
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        missing.append("X-Frame-Options")
    if "x-content-type-options" not in h:
        missing.append("X-Content-Type-Options")
    if "referrer-policy" not in h:
        missing.append("Referrer-Policy")
    if missing:
        F.add("low", "Missing security headers: " + ", ".join(missing), where, "-", "web",
              "absent from the homepage response", "confirmed", "headers")
    srv = h.get("server", "")
    if re.search(r"\d+\.\d+", srv):
        F.add("low", f"Server version disclosed: {srv}", where, "-", "web", f"Server: {srv}", "confirmed", "headers")
    if re.search(r"\d+\.\d+", h.get("x-powered-by", "")):
        F.add("low", f"Technology version disclosed: {h['x-powered-by']}", where, "-", "web",
              f"X-Powered-By: {h['x-powered-by']}", "confirmed", "headers")
    for c in home.get("cookies", []):
        cname = c.split("=", 1)[0].strip()
        flags = c.lower()
        bad = []
        if "httponly" not in flags:
            bad.append("HttpOnly")
        if tgt.scheme == "https" and "secure" not in flags:
            bad.append("Secure")
        if bad:
            F.add("low", f"Cookie '{cname}' missing {'/'.join(bad)}", where, "-", "web",
                  "Set-Cookie flags", "confirmed", "headers")
    if tgt.scheme == "https" and not tgt.is_ip:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((tgt.host, tgt.port or 443), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=tgt.host):
                    pass
        except ssl.SSLCertVerificationError as e:
            F.add("medium", "TLS certificate failed verification", where, "-", "web",
                  (e.verify_message or str(e))[:120], "confirmed", "tls")
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Subdomain enumeration + validation
# ---------------------------------------------------------------------------

GOBUSTER_RE = re.compile(r"Found:\s+(\S+)(?:\s+\[([^\]]*)\])?")


def run_gobuster_dns(domain, wl, args, outdir, wildcard):
    if not which("gobuster"):
        warn("gobuster not found - skipping DNS subdomain scan.")
        return []
    raw = os.path.join(outdir, "gobuster_dns_raw.txt")
    cmd = ["gobuster", "dns", "-d", domain, "-w", wl, "-t", str(min(args.threads, 100)), "-q", "-i"]
    if wildcard:
        cmd.append("--wildcard")
    if args.resolver:
        cmd += ["-r", args.resolver]
    rc, out, errtxt = run(cmd, timeout=args.timeout)
    with open(raw, "w") as f:
        f.write(out or "")
        if errtxt:
            f.write("\n--- stderr ---\n" + errtxt)
    res = []
    for line in (ANSI_RE.sub("", out or "")).replace("\r", "\n").splitlines():
        m = GOBUSTER_RE.search(line)
        if m:
            ips = [x.strip() for x in (m.group(2) or "").split(",") if x.strip()]
            res.append({"subdomain": m.group(1).rstrip(".").lower(), "ips": ips})
    if rc not in (0, -1) and not res:
        warn("gobuster exited with an error: " + (errtxt or out or "").strip().splitlines()[-1][:160]
             if (errtxt or out).strip() else "gobuster exited with an error")
    return res


def _maybe_b64(v):
    if re.fullmatch(r"[A-Za-z0-9+/]{4,}={0,2}", v) and len(v) % 4 == 0:
        try:
            d = base64.b64decode(v).decode("ascii")
            if re.fullmatch(r"[a-z0-9._-]+", d.lower()):
                return d
        except Exception:  # noqa: BLE001
            pass
    return v


def run_ffuf_vhost(tgt, domain, wl, args, outdir):
    if not which("ffuf"):
        warn("ffuf not found - skipping vhost fuzzing.")
        return []
    out_json = os.path.join(outdir, "ffuf_vhosts.json")
    if os.path.exists(out_json):
        os.remove(out_json)
    cmd = ["ffuf", "-w", wl, "-u", tgt.root, "-H", f"Host: FUZZ.{domain}", "-mc", "all", "-ac",
           "-of", "json", "-o", out_json, "-t", str(args.threads), "-s", "-k"]
    for h in args.header or []:
        cmd += ["-H", h]
    if args.proxy:
        cmd += ["-x", args.proxy]
    run(cmd, timeout=args.timeout)
    res = []
    if os.path.exists(out_json):
        try:
            with open(out_json) as f:
                data = json.load(f)
            for r in data.get("results", []):
                host = r.get("host") or ""
                if not host.endswith(domain):
                    fz = _maybe_b64((r.get("input") or {}).get("FUZZ", ""))
                    host = f"{fz}.{domain}" if fz else ""
                if host:
                    res.append({"subdomain": host.lower(), "status": r.get("status"), "length": r.get("length")})
        except (OSError, json.JSONDecodeError):
            warn("Could not parse ffuf JSON output.")
    return res


def validate_subdomains(http, tgt, domain, cands, resolver, wildcard_ips, vhost_samples):
    """cands: {sub: {"sources": set, "ips": set}} -> list of validated records."""
    out = []

    def one(sub, c):
        ips = set(c["ips"]) or set(dns_lookup(sub, resolver))
        real_ips = sorted(ips - set(wildcard_ips))
        vh = None
        if tgt.ip or tgt.host:
            r = http.get(tgt.root + "/", extra={"Host": sub})
            if "error" not in r:
                sig = make_sig(r, "/")
                vh = {"status": r["status"], "length": r["len"], "title": get_title(body_text(r)),
                      "distinct": not matches_baseline(sig, vhost_samples) if vhost_samples else None}
        sources = sorted(c["sources"])
        dns_ok = bool(real_ips)
        vhost_ok = bool(vh and vh["distinct"])
        if dns_ok and vhost_ok:
            conf, why = "confirmed", "resolves in DNS and serves distinct vhost content"
        elif dns_ok:
            conf, why = "confirmed", "resolves in DNS" + (" (non-wildcard IP)" if wildcard_ips else "")
        elif vhost_ok:
            conf, why = "probable", "distinct vhost response, no DNS record (add to hosts file to browse)"
        else:
            conf, why = "rejected", ("wildcard DNS answer only" if ips and not real_ips else
                                     "no DNS record and vhost identical to catch-all baseline")
        return {"subdomain": sub, "ips": real_ips or sorted(ips), "sources": sources,
                "http_status": vh["status"] if vh else None, "http_len": vh["length"] if vh else None,
                "title": vh["title"] if vh else "", "dns": dns_ok, "vhost": vhost_ok,
                "confidence": conf, "reason": why}

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = [ex.submit(one, s, c) for s, c in cands.items()]
        for f in futs:
            out.append(f.result())
    return sorted(out, key=lambda x: x["subdomain"])


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def status_color(status):
    if status is None:
        return C.YELLOW
    if status == 404:
        return C.RED
    if 200 <= status < 300 or status in (301, 302, 307, 308):
        return C.GREEN
    return C.YELLOW


def print_table(headers, rows):
    widths = [max(vlen(str(r[i])) for r in [headers] + rows) for i in range(len(headers))]
    print("  " + " | ".join(pad(f"{C.BOLD}{h}{C.RESET}", widths[i]) for i, h in enumerate(headers)))
    print("  " + "-+-".join("-" * w for w in widths))
    for r in rows:
        print("  " + " | ".join(pad(str(c), widths[i]) for i, c in enumerate(r)))


def conf_col(c):
    col = {"confirmed": C.GREEN, "probable": C.YELLOW, "rejected": C.RED, "lead": C.BLUE}.get(c, "")
    return f"{col}{c}{C.RESET}"


def next_steps(ctx):
    s = []
    subs = [x for x in ctx["subdomains"] if x["confidence"] != "rejected"]
    if subs:
        s.append(f"{len(subs)} subdomain(s) found -> add vhost-only ones to your hosts file and re-run "
                 f"WebRecon against each (python3 webrecon.py -t http://<sub>).")
    if any("Exposed .git" in f["title"] for f in ctx["findings"].items):
        s.append("Exposed .git -> retrieve the repository contents for review (secrets, history, source).")
    if any("environment file" in f["title"] for f in ctx["findings"].items):
        s.append("Exposed .env -> treat contained secrets as compromised; report immediately.")
    if any(f["title"].startswith("Admin / login") for f in ctx["findings"].items):
        s.append("Admin/login interfaces found -> review authentication, default credentials policy and rate limiting.")
    if ctx["tech"]["verdict"] not in ("Custom / Unidentified",):
        s.append(f"Technology '{ctx['tech']['verdict']}' -> check version-specific issues (e.g. wpscan / droopescan / nuclei templates).")
    if any(f["title"].startswith("DNS zone transfer") for f in ctx["findings"].items):
        s.append("Zone transfer allowed -> full record set is exposed; review internal hostnames.")
    return s


def build_summary(ctx):
    d, F, t = ctx["dirs"], ctx["findings"], ctx["tech"]
    valid = [e for e in d if e.get("valid") is True]
    rej = [e for e in d if e.get("valid") is False]
    subs = [x for x in ctx["subdomains"] if x["confidence"] != "rejected"]
    L = [f"# WebRecon summary - {ctx['target'].base}", "",
         f"- Scan started : {ctx['start'].isoformat(timespec='seconds')}",
         f"- Duration     : {ctx['elapsed']}",
         f"- Baseline     : not-found answers look like HTTP {', '.join(map(str, ctx['baseline_statuses'])) or '?'}"
         + (" (SOFT-404 / catch-all behaviour detected)" if any(s != 404 for s in ctx['baseline_statuses']) else ""),
         "", "## Validation",
         f"- Paths reported by feroxbuster/probes : {len(d)}",
         f"- Validated (re-requested, differs from baseline) : {len(valid)}",
         f"- Rejected : {len(rej)}  ({ctx['reject_breakdown']})",
         f"- Subdomain candidates : {ctx['sub_candidates']}  ->  {len(subs)} kept, {ctx['sub_candidates'] - len(subs)} rejected",
         f"- Wildcard DNS : {', '.join(ctx['wildcard_ips']) or 'not detected'}",
         "", f"## Technology: {t['verdict']} (confidence: {t['confidence']})"]
    for tech, sc in list(t["scores"].items())[:6]:
        L.append(f"- {tech} (score {sc}): " + "; ".join(t["evidence"].get(tech, [])[:3]))
    L += ["", "## Findings"]
    if F.items:
        L += ["| Severity | Confidence | Where | Finding | Evidence |", "|---|---|---|---|---|"]
        for f in F.sorted():
            L.append(f"| {f['severity']} | {f['confidence']} | {f['where']} | {f['title'].replace('|', '/')} | "
                     f"{f['evidence'][:160].replace('|', '/')} |")
    else:
        L.append("No findings from the checks that were run. This is not proof of absence.")
    L += ["", "## Validated paths", "| Status | Kind | Length | URL | Source |", "|---|---|---|---|---|"]
    for e in sorted(valid, key=lambda x: (x["final_status"], x["url"])):
        L.append(f"| {e['final_status']} | {e['kind']} | {e.get('final_len', '')} | {e['url']} | {e['source']} |")
    L += ["", "## Subdomains", "| Subdomain | IP(s) | HTTP | Sources | Confidence | Why |", "|---|---|---|---|---|---|"]
    for x in subs:
        L.append(f"| {x['subdomain']} | {', '.join(x['ips'])} | {x['http_status'] or '-'} {x['title'][:30]} | "
                 f"{', '.join(x['sources'])} | {x['confidence']} | {x['reason']} |")
    if ctx["dnsrec"].get("ns"):
        L += ["", "## DNS", f"- NS: {', '.join(ctx['dnsrec']['ns'])}", f"- MX: {', '.join(ctx['dnsrec']['mx']) or '-'}"]
    steps = next_steps(ctx)
    if steps:
        L += ["", "## Suggested next steps"] + [f"- {s}" for s in steps]
    L += ["", "## Commands executed"] + [f"- `{c}`" for c in ctx["commands"]]
    L += ["", "_Confidence: confirmed = content/DNS proof or independent re-check; probable = single weaker signal; "
              "rejected items are kept in report.json for audit._"]
    return L


def print_console_report(ctx):
    d, F, t = ctx["dirs"], ctx["findings"], ctx["tech"]
    valid = [e for e in d if e.get("valid") is True]
    unval = [e for e in d if e.get("valid") is None]
    rej = [e for e in d if e.get("valid") is False]
    subs = [x for x in ctx["subdomains"] if x["confidence"] != "rejected"]

    print("\n" + "=" * 78)
    print(f" {C.BOLD}VALIDATED DIRECTORY / FILE FINDINGS - {ctx['target'].base}{C.RESET}")
    print("=" * 78)
    rows = []
    for e in sorted(valid + unval, key=lambda x: (x.get("final_status") or x["status"] or 0, x["url"])):
        st = e.get("final_status") or e["status"]
        mark = "ok" if e.get("valid") else "?"
        rows.append([f"{status_color(st)}{st}{C.RESET}", e["kind"], str(e.get("final_len", e["length"])),
                     mark, e["url"]])
    if rows:
        print_table(["Status", "Kind", "Length", "Valid", "URL"], rows)
    else:
        print("  No validated directory/file findings.")

    print(f"\n{C.MAGENTA}{C.BOLD} GOLDEN FINDINGS - SUBDOMAINS{C.RESET}")
    if subs:
        print_table(["Subdomain", "IP(s)", "HTTP", "Sources", "Confidence"],
                    [[f"{C.MAGENTA}{x['subdomain']}{C.RESET}", ", ".join(x["ips"]) or "-",
                      f"{x['http_status'] or '-'} {x['title'][:24]}".strip(), "+".join(x["sources"]),
                      conf_col(x["confidence"])] for x in subs])
    else:
        print("  None found.")

    print("\n" + "=" * 78)
    print(f" {C.BOLD}FINDINGS{C.RESET}")
    print("=" * 78)
    if F.items:
        print_table(["Severity", "Confidence", "Finding", "Where"],
                    [[f"{sev_color(f['severity'])}{f['severity'].upper()}{C.RESET}", conf_col(f["confidence"]),
                      f["title"][:62], f["where"][-60:]] for f in F.sorted()])
    else:
        print("  No findings from the checks that were run (not proof of absence).")

    sev = {}
    for f in F.items:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    print("\n" + "=" * 78)
    print(f" {C.BOLD}SUMMARY{C.RESET}")
    print("=" * 78)
    print(f" Target                : {ctx['target'].base}")
    print(f" Duration              : {ctx['elapsed']}")
    soft = any(s != 404 for s in ctx["baseline_statuses"])
    print(f" Not-found behaviour   : HTTP {', '.join(map(str, ctx['baseline_statuses'])) or '?'}"
          + (f"  {C.YELLOW}(soft-404/catch-all: results were filtered against it){C.RESET}" if soft else ""))
    dirs = sum(1 for e in valid if e["kind"].startswith("DIR"))
    print(f" Paths reported        : {len(d)}")
    print(f"   {C.GREEN}Validated{C.RESET}           : {len(valid)}  ({dirs} directories, {len(valid) - dirs} files)")
    print(f"   {C.RED}Rejected{C.RESET}            : {len(rej)}  ({ctx['reject_breakdown']})")
    if unval:
        print(f"   {C.YELLOW}Not validated{C.RESET}       : {len(unval)}")
    print(f" Subdomains            : {len(subs)} kept of {ctx['sub_candidates']} candidate(s)"
          + (f"   wildcard DNS: {', '.join(ctx['wildcard_ips'])}" if ctx["wildcard_ips"] else ""))
    print(f" Technology            : {C.BOLD}{t['verdict']}{C.RESET} (confidence: {t['confidence']})")
    for tech, sc in list(t["scores"].items())[:4]:
        print(f"     {tech:<14} score {sc}: {'; '.join(t['evidence'].get(tech, [])[:2])}")
    sev_str = ", ".join(f"{sev_color(s)}{s}:{n}{C.RESET}" for s, n in
                        sorted(sev.items(), key=lambda kv: SEV_ORDER[kv[0]])) or "none"
    nconf = sum(1 for f in F.items if f["confidence"] == "confirmed")
    print(f" Findings              : {len(F.items)} ({sev_str}); {nconf} confirmed")
    steps = next_steps(ctx)
    if steps:
        print("\n Suggested next steps:")
        for s in steps:
            print(f"   - {s}")
    print("=" * 78 + "\n")


def save_reports(outdir, ctx):
    d, F = ctx["dirs"], ctx["findings"]
    paths = {}

    def clean(e):
        return {k: v for k, v in e.items() if not k.startswith("_")}

    p = os.path.join(outdir, "directories.csv")
    with open(p, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Status", "Kind", "Length", "URL", "Valid", "Reason", "Source", "Title"])
        for e in d:
            if e.get("valid") is not False:
                w.writerow([e.get("final_status") or e["status"], e["kind"], e.get("final_len", e["length"]),
                            e["url"], e.get("valid"), e.get("reason", ""), e["source"], e.get("title", "")])
    paths["directories.csv"] = p
    p = os.path.join(outdir, "subdomains.csv")
    with open(p, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Subdomain", "IPs", "HTTP", "Title", "Sources", "Confidence", "Reason"])
        for x in ctx["subdomains"]:
            if x["confidence"] != "rejected":
                w.writerow([x["subdomain"], ",".join(x["ips"]), x["http_status"], x["title"],
                            "+".join(x["sources"]), x["confidence"], x["reason"]])
    paths["subdomains.csv"] = p
    p = os.path.join(outdir, "findings.csv")
    with open(p, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Severity", "Confidence", "Finding", "Where", "Evidence", "Source"])
        for x in F.sorted():
            w.writerow([x["severity"], x["confidence"], x["title"], x["where"], x["evidence"], x["source"]])
    paths["findings.csv"] = p
    p = os.path.join(outdir, "report.json")
    with open(p, "w") as f:
        json.dump({"tool": f"webrecon {VERSION}", "target": ctx["target"].base,
                   "started": ctx["start"].isoformat(), "duration": str(ctx["elapsed"]),
                   "baseline_statuses": ctx["baseline_statuses"], "wildcard_dns": ctx["wildcard_ips"],
                   "directories": [clean(e) for e in d], "subdomains": ctx["subdomains"],
                   "technology": ctx["tech"], "dns": ctx["dnsrec"], "findings": F.sorted(),
                   "commands": ctx["commands"]}, f, indent=2, default=str)
    paths["report.json"] = p
    p = os.path.join(outdir, "summary.md")
    with open(p, "w") as f:
        f.write("\n".join(build_summary(ctx)))
    paths["summary.md"] = p
    return paths


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def confirm_authorization(args):
    if args.yes:
        return True
    if not sys.stdin.isatty():
        err("Non-interactive session: pass --yes to confirm you are authorized to test the target.")
        return False
    print(f"  {C.YELLOW}Testing web applications without permission is illegal in most jurisdictions.{C.RESET}")
    return input("  Do you have authorization to test this target? [y/N] ").strip().lower() in ("y", "yes")


def main():
    ap = argparse.ArgumentParser(description="WebRecon - validated web enumeration "
                                             "(feroxbuster + ffuf vhost + gobuster dns).")
    ap.add_argument("-t", "--target", help="Target URL, e.g. https://target.tld or http://10.10.10.5:8080")
    ap.add_argument("-o", "--outdir", help="Output directory")
    ap.add_argument("--domain", help="Base domain for subdomain/vhost enumeration (needed when -t is an IP)")
    ap.add_argument("--wordlist-size", choices=["medium", "large"], default="medium")
    ap.add_argument("--dir-wordlist", help="Custom directory wordlist")
    ap.add_argument("--sub-wordlist", help="Custom subdomain wordlist")
    ap.add_argument("--extensions", default="php,html,txt,js,bak,zip,old,config,xml,json")
    ap.add_argument("--threads", type=int, default=50)
    ap.add_argument("--depth", type=int, default=2)
    ap.add_argument("--timeout", type=int, default=1800, help="Per-tool timeout in seconds")
    ap.add_argument("--rate-limit", type=int, help="Max requests/second for feroxbuster")
    ap.add_argument("-H", "--header", action="append", help="Extra header 'Name: value' (repeatable)")
    ap.add_argument("--cookie", help="Cookie header value")
    ap.add_argument("--user-agent", default="Mozilla/5.0 (X11; Linux x86_64) WebRecon/" + VERSION)
    ap.add_argument("--proxy", help="HTTP proxy, e.g. http://127.0.0.1:8080 (Burp/ZAP)")
    ap.add_argument("--resolver", help="DNS resolver host[:port] for subdomain work")
    ap.add_argument("--skip-feroxbuster", action="store_true")
    ap.add_argument("--skip-ffuf", action="store_true")
    ap.add_argument("--skip-gobuster", action="store_true")
    ap.add_argument("--no-validate", action="store_true", help="Do not re-request/validate paths (not recommended)")
    ap.add_argument("--max-validate", type=int, default=3000, help="Max paths to validate (default 3000)")
    ap.add_argument("--whatweb", action="store_true", help="Add whatweb results to fingerprinting")
    ap.add_argument("--check-tools", action="store_true")
    ap.add_argument("--auto-install", action="store_true", help="Install missing tools/wordlists without prompting")
    ap.add_argument("--no-install", action="store_true", help="Never offer to install anything")
    ap.add_argument("-y", "--yes", action="store_true", help="Confirm authorization (non-interactive)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--no-banner", action="store_true")
    args = ap.parse_args()

    if sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR"):
        C.enable()
    if not args.no_banner:
        print_banner()
    if platform.system() == "Windows":
        err("Windows is not supported natively. Use WSL, Linux or macOS.")
        return 1
    if args.check_tools:
        print_tool_table()
        return 0
    if not args.target:
        ap.error("a target is required (-t)")

    print_tool_table()
    if not ensure_tools(args):
        return 1

    tgt = Target(args.target, args.domain)
    if not tgt.host:
        err("Could not parse the target host.")
        return 1
    if not tgt.is_ip and not tgt.ip and not args.resolver:
        err(f"Cannot resolve {tgt.host}. Check the name or pass an IP with --domain.")
        return 1

    # wordlists
    allow_install = not args.no_install
    dir_wl = args.dir_wordlist
    if not args.skip_feroxbuster and not dir_wl:
        fname = f"raft-{args.wordlist_size}-directories.txt"
        dir_wl = ensure_wordlist(fname, args.auto_install, allow_install)
    sub_wl = args.sub_wordlist
    want_subs = (not args.skip_ffuf or not args.skip_gobuster) and tgt.domain
    if want_subs and not sub_wl:
        sub_wl = ensure_wordlist("subdomains-top1million-5000.txt", args.auto_install, allow_install)
    if not args.skip_feroxbuster and (not dir_wl or not os.path.exists(dir_wl)):
        err("Directory wordlist unavailable. Pass --dir-wordlist or allow the download.")
        return 1
    if want_subs and (not sub_wl or not os.path.exists(sub_wl)):
        warn("Subdomain wordlist unavailable - subdomain enumeration will be skipped.")
        want_subs = False
    if not tgt.domain and (not args.skip_ffuf or not args.skip_gobuster):
        warn("Target is an IP and no --domain was given: subdomain/vhost enumeration skipped.")
    if tgt.domain and tgt.domain.count(".") >= 2 and not args.domain and want_subs:
        warn(f"Subdomains will be enumerated under '{tgt.domain}'. Use --domain to enumerate a parent domain instead.")

    if not confirm_authorization(args):
        err("Authorization not confirmed - aborting.")
        return 1

    start = datetime.now()
    outdir = args.outdir or f"webrecon_{re.sub(r'[^A-Za-z0-9._-]', '_', tgt.netloc)}_{start.strftime('%Y%m%d_%H%M%S')}"
    os.makedirs(outdir, exist_ok=True)
    info(f"Target     : {tgt.base}")
    info(f"Domain     : {tgt.domain or '-'}    IP: {tgt.ip or '-'}")
    info(f"Output dir : {outdir}")
    F = Findings()
    http = Http(http_headers(args), args.proxy)

    # --- calibration -------------------------------------------------------
    info("Calibrating: learning how the target answers non-existent paths...")
    home = http.get(tgt.url("/"))
    if "error" in home:
        err(f"Target is not reachable over HTTP(S): {home['error']}")
        return 1
    baseline, bstat = calibrate(http, tgt)
    if any(s != 404 for s in bstat):
        warn(f"Target does NOT return 404 for missing pages (got {bstat}). Soft-404 filtering is active.")
    else:
        ok("Target returns real 404s for missing pages.")

    # --- content discovery ---------------------------------------------------
    entries = []
    if not args.skip_feroxbuster:
        info(f"Starting feroxbuster ({os.path.basename(dir_wl)})...")
        entries = run_feroxbuster(tgt, dir_wl, args, outdir)
        ok(f"feroxbuster reported {len(entries)} path(s).")
    else:
        info("Skipping feroxbuster.")

    if args.no_validate:
        for e in entries:
            e.update(kind=kind_of(e["url"], e["status"], e.get("location", "")), valid=None,
                     reason="validation disabled")
    elif entries:
        info("Validating every hit (re-request + compare with baseline)...")
        validate_all(http, entries, baseline, bstat, 10, args.max_validate)

    if not args.no_validate:
        info("Probing well-known sensitive paths with content proof...")
        have = {e["url"] for e in entries}
        extra = probe_common(http, tgt, baseline, bstat, have)
        entries += extra
        entries += expand_robots(http, tgt, baseline, bstat, entries, F)
    for e in entries:
        analyze_entry(e, F)

    rej_reasons = {}
    for e in entries:
        if e.get("valid") is False:
            k = e["reason"].split(" (")[0].split(":")[0]
            rej_reasons[k] = rej_reasons.get(k, 0) + 1
    reject_breakdown = ", ".join(f"{n} {k}" for k, n in rej_reasons.items()) or "none"

    # --- DNS + subdomains -----------------------------------------------------
    dnsrec, wildcard_ips, subdomains, sub_candidates = {"ns": [], "mx": [], "txt": [], "axfr": []}, [], [], 0
    if tgt.domain and want_subs:
        info("DNS reconnaissance...")
        dnsrec = dns_recon(tgt.domain, args.resolver, F)
        wildcard_ips = detect_wildcard_dns(tgt.domain, args.resolver) if which("dig") or not args.resolver else []
        if wildcard_ips:
            warn(f"Wildcard DNS detected ({', '.join(wildcard_ips)}). DNS results will be filtered against it.")
        cands = {}
        if not args.skip_gobuster:
            info("Starting gobuster DNS enumeration...")
            gb = run_gobuster_dns(tgt.domain, sub_wl, args, outdir, bool(wildcard_ips))
            ok(f"gobuster reported {len(gb)} name(s).")
            for r in gb:
                c = cands.setdefault(r["subdomain"], {"sources": set(), "ips": set()})
                c["sources"].add("gobuster")
                c["ips"].update(r["ips"])
        if not args.skip_ffuf:
            info("Starting ffuf vhost (Host header) fuzzing...")
            ff = run_ffuf_vhost(tgt, tgt.domain, sub_wl, args, outdir)
            ok(f"ffuf reported {len(ff)} vhost(s).")
            for r in ff:
                c = cands.setdefault(r["subdomain"], {"sources": set(), "ips": set()})
                c["sources"].add("ffuf")
        sub_candidates = len(cands)
        if cands:
            info("Validating subdomain candidates (DNS + vhost baseline)...")
            vh_samples = []
            for _ in range(3):
                r = http.get(tgt.root + "/", extra={"Host": f"{rand_token()}.{tgt.domain}"})
                if "error" not in r:
                    vh_samples.append(make_sig(r, "/"))
            subdomains = validate_subdomains(http, tgt, tgt.domain, cands, args.resolver, wildcard_ips, vh_samples)
            for x in subdomains:
                if x["confidence"] != "rejected":
                    F.add("info", f"Subdomain discovered: {x['subdomain']}", x["subdomain"], "-", "dns",
                          x["reason"], x["confidence"], "+".join(x["sources"]))

    # --- fingerprint + hygiene --------------------------------------------------
    info("Fingerprinting technology (scored + actively verified)...")
    names = run_whatweb(tgt.base, outdir) if args.whatweb else []
    tech = fingerprint(http, tgt, home, names)
    hygiene(tgt, home, F, tech)

    ctx = {"target": tgt, "dirs": entries, "subdomains": subdomains, "sub_candidates": sub_candidates,
           "wildcard_ips": wildcard_ips, "tech": tech, "findings": F, "dnsrec": dnsrec, "start": start,
           "elapsed": datetime.now() - start, "baseline_statuses": bstat, "reject_breakdown": reject_breakdown,
           "commands": list(CMD_LOG)}
    print_console_report(ctx)
    paths = save_reports(outdir, ctx)
    ok("Reports saved:")
    for p in paths.values():
        print(f"    {p}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")
        sys.exit(130)
