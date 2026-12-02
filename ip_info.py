#!/usr/bin/env python3
"""
IP Info — look up public information about an IP address.

Core (no setup required):
  - Reverse DNS (PTR)
  - Geolocation (city/region/country/continent/currency/timezone) via ip-api.com
  - ASN / ISP / organization, mobile/proxy/VPN/hosting flags
  - WHOIS (if a 'whois' client is available)
  - Ping latency
  - Optional common-port scan
  - Local network device discovery (your own subnet only)

Optional (needs a free API key — see config.json.example):
  - Threat intel: AbuseIPDB abuse score, VirusTotal vendor verdicts, Shodan banners
  - TLS certificate inspection (issuer, expiry, SANs) — no key needed, just --ssl
  - HTTP banner grab (server header, page title) — no key needed, just --banner
  - Traceroute — no key needed, just --traceroute
  - Batch mode over a file of IPs, CSV/JSON export

Usage:
  python ip_info.py 8.8.8.8
  python ip_info.py 1.1.1.1 --json
  python ip_info.py 1.1.1.1 --ssl --banner --traceroute --threat
  python ip_info.py --devices
  python ip_info.py --batch ips.txt --csv report.csv
"""
import argparse
import concurrent.futures
import csv
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

if sys.platform != "win32" and "--help" not in sys.argv and "-h" not in sys.argv:
    pass  # engine also runs fine on non-Windows for dev/testing; GUI targets Windows

try:
    import winreg  # noqa: F401  (unused here, kept for parity with persistence_auditor env)
except ImportError:
    winreg = None

CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-alt",
}


# ---------------------------------------------------------------- config / API keys

def load_config():
    """
    API keys come from, in order of preference:
      1. Environment variables (ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY, SHODAN_API_KEY)
      2. config.json next to this script (see config.json.example)
    All are optional — features that need a missing key report that plainly
    instead of failing.
    """
    cfg = {"abuseipdb": "", "virustotal": "", "shodan": ""}
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, encoding="utf-8") as f:
                data = json.load(f)
            for k in cfg:
                cfg[k] = data.get(k, "")
        except (OSError, json.JSONDecodeError):
            pass
    cfg["abuseipdb"] = os.environ.get("ABUSEIPDB_API_KEY", cfg["abuseipdb"])
    cfg["virustotal"] = os.environ.get("VIRUSTOTAL_API_KEY", cfg["virustotal"])
    cfg["shodan"] = os.environ.get("SHODAN_API_KEY", cfg["shodan"])
    return cfg


def _http_json(url, headers=None, timeout=8):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode()), None
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode())
        except Exception:
            body = None
        return body, f"HTTP {e.code}"
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as e:
        return None, str(e)


# ---------------------------------------------------------------- basics

def resolve(target):
    """Return (ip, was_hostname)."""
    try:
        socket.inet_aton(target)
        return target, False
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(target)
        return ip, True
    except socket.gaierror as e:
        sys.exit(f"Could not resolve '{target}': {e}")


def is_private(ip):
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def geo_lookup(ip):
    """Free, no-key geolocation + ASN lookup via ip-api.com."""
    fields = ("status,message,continent,continentCode,country,countryCode,region,regionName,"
              "city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,reverse,"
              "mobile,proxy,hosting,query")
    url = f"http://ip-api.com/json/{ip}?fields={fields}"
    data, err = _http_json(url)
    if not data or data.get("status") != "success":
        return None
    return data


def whois_lookup(ip):
    client = shutil.which("whois")
    if not client:
        return None
    try:
        r = subprocess.run([client, ip], capture_output=True, timeout=10, text=True)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0 or not r.stdout.strip():
        return None
    keep_keys = ("netrange", "cidr", "orgname", "org-name", "organization",
                 "country", "regdate", "updated", "abuse", "netname", "descr")
    lines = []
    for line in r.stdout.splitlines():
        if ":" in line and line.split(":", 1)[0].strip().lower() in keep_keys:
            lines.append(line.strip())
    return "\n".join(lines[:15]) if lines else r.stdout[:800]


def ping(ip, count=3):
    system = platform.system().lower()
    count_flag = "-n" if system == "windows" else "-c"
    timeout_flag = "-w" if system == "windows" else "-W"
    timeout_val = "1000" if system == "windows" else "1"
    cmd = ["ping", count_flag, str(count), timeout_flag, timeout_val, ip]
    try:
        start = time.time()
        r = subprocess.run(cmd, capture_output=True, timeout=count * 3 + 3, text=True)
        elapsed = time.time() - start
    except (OSError, subprocess.TimeoutExpired):
        return {"reachable": False}
    out = r.stdout
    reachable = r.returncode == 0 and "ttl=" in out.lower()
    avg_ms = None
    m = re.search(r"Average = (\d+)ms", out) or re.search(r"=\s*[\d.]+/([\d.]+)/", out)
    if m:
        try:
            avg_ms = float(m.group(1))
        except ValueError:
            pass
    return {"reachable": reachable, "raw_seconds": round(elapsed, 2), "avg_ms": avg_ms}


def extract_exe(cmd):
    cmd = os.path.expandvars((cmd or "").strip())
    if not cmd:
        return ""
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd[1:]
    m = re.match(r"^(.+?\.(?:exe|bat|cmd|ps1|vbs|vbe|js|jse|wsf|dll|com|scr|lnk))(?:\s|$)", cmd, re.I)
    if m:
        return m.group(1)
    return cmd.split(" ")[0]


# ---------------------------------------------------------------- port scan

def scan_port(ip, port, timeout=0.6):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        result = s.connect_ex((ip, port))
        return port, result == 0
    finally:
        s.close()


def port_scan(ip, ports):
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        futures = {ex.submit(scan_port, ip, p): p for p in ports}
        for f in concurrent.futures.as_completed(futures):
            port, is_open = f.result()
            if is_open:
                open_ports.append(port)
    return sorted(open_ports)


# ---------------------------------------------------------------- TLS cert

def ssl_cert_info(ip, port=443, server_name=None, timeout=6):
    """Grab and parse the TLS certificate presented on ip:port. No key needed."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_name or ip) as tls:
                der = tls.getpeercert(binary_form=True)
                cert = tls.getpeercert()  # may be {} since verify_mode is CERT_NONE
                cipher = tls.cipher()
    except (OSError, ssl.SSLError, socket.timeout) as e:
        return {"error": str(e)}

    # getpeercert() often returns {} when not verifying, so also decode manually if possible
    info = {"protocol": cipher[1] if cipher else None, "cipher": cipher[0] if cipher else None}

    if cert:
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
        info.update({
            "subject_cn": subject.get("commonName"),
            "issuer_cn": issuer.get("commonName"),
            "issuer_org": issuer.get("organizationName"),
            "not_before": cert.get("notBefore"),
            "not_after": cert.get("notAfter"),
            "san": sans,
        })
    else:
        # Fallback: decode the DER cert with a temp verifying context to pull fields
        try:
            ctx2 = ssl.create_default_context()
            with socket.create_connection((ip, port), timeout=timeout) as sock2:
                with ctx2.wrap_socket(sock2, server_hostname=server_name or ip) as tls2:
                    cert2 = tls2.getpeercert()
            if cert2:
                subject = dict(x[0] for x in cert2.get("subject", []))
                issuer = dict(x[0] for x in cert2.get("issuer", []))
                sans = [v for k, v in cert2.get("subjectAltName", []) if k == "DNS"]
                info.update({
                    "subject_cn": subject.get("commonName"),
                    "issuer_cn": issuer.get("commonName"),
                    "issuer_org": issuer.get("organizationName"),
                    "not_before": cert2.get("notBefore"),
                    "not_after": cert2.get("notAfter"),
                    "san": sans,
                    "verified": True,
                })
        except (OSError, ssl.SSLError, socket.timeout):
            info["note"] = "certificate present but could not be fully parsed (self-signed or non-standard chain)"
    return info


# ---------------------------------------------------------------- HTTP banner

def http_banner(ip, port=80, use_tls=None, timeout=6):
    """Fetch headers + <title> from a web service. No key needed."""
    if use_tls is None:
        use_tls = port in (443, 8443)
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{ip}:{port}/"
    req = urllib.request.Request(url, headers={"User-Agent": "ip_info-tool/1.0"})
    ctx = ssl._create_unverified_context() if use_tls else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            headers = dict(r.getheaders())
            body = r.read(4096).decode(errors="replace")
            status = r.status
    except urllib.error.HTTPError as e:
        headers = dict(e.headers) if e.headers else {}
        body = ""
        status = e.code
    except (urllib.error.URLError, OSError, socket.timeout) as e:
        return {"error": str(e)}

    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return {
        "status": status,
        "server": headers.get("Server"),
        "powered_by": headers.get("X-Powered-By"),
        "title": title_match.group(1).strip()[:200] if title_match else None,
        "content_type": headers.get("Content-Type"),
    }


# ---------------------------------------------------------------- traceroute

def traceroute(target, max_hops=30, timeout_per_hop=2):
    system = platform.system().lower()
    if system == "windows":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", target]
    else:
        cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", target]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=max_hops * timeout_per_hop + 10, text=True)
    except (OSError, subprocess.TimeoutExpired):
        return {"error": "traceroute/tracert not available or timed out"}
    hops = []
    for line in r.stdout.splitlines():
        m = re.match(r"\s*(\d+)\D+((?:\d{1,3}\.){3}\d{1,3}|\*)", line)
        if m:
            hops.append({"hop": int(m.group(1)), "ip": m.group(2)})
    return {"hops": hops, "raw": r.stdout}


# ---------------------------------------------------------------- threat intel

def threat_abuseipdb(ip, api_key):
    if not api_key:
        return {"configured": False, "note": "no AbuseIPDB API key — add one to config.json (free tier available)"}
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
    data, err = _http_json(url, headers={"Key": api_key, "Accept": "application/json"})
    if err or not data:
        return {"configured": True, "error": err or "no response"}
    d = data.get("data", {})
    return {
        "configured": True,
        "abuse_score_pct": d.get("abuseConfidenceScore"),
        "total_reports": d.get("totalReports"),
        "country": d.get("countryCode"),
        "is_whitelisted": d.get("isWhitelisted"),
        "last_reported": d.get("lastReportedAt"),
    }


def threat_virustotal(ip, api_key):
    if not api_key:
        return {"configured": False, "note": "no VirusTotal API key — add one to config.json (free tier available)"}
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    data, err = _http_json(url, headers={"x-apikey": api_key})
    if err or not data:
        return {"configured": True, "error": err or "no response"}
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {
        "configured": True,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
    }


def threat_shodan(ip, api_key):
    if not api_key:
        return {"configured": False, "note": "no Shodan API key — add one to config.json (free tier available)"}
    url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"
    data, err = _http_json(url)
    if err or not data:
        return {"configured": True, "error": err or "no response"}
    return {
        "configured": True,
        "open_ports": data.get("ports", []),
        "org": data.get("org"),
        "os": data.get("os"),
        "hostnames": data.get("hostnames", []),
        "vulns": list(data.get("vulns", [])) if data.get("vulns") else [],
    }


def full_threat_intel(ip, cfg):
    return {
        "abuseipdb": threat_abuseipdb(ip, cfg.get("abuseipdb", "")),
        "virustotal": threat_virustotal(ip, cfg.get("virustotal", "")),
        "shodan": threat_shodan(ip, cfg.get("shodan", "")),
    }


# ---------------------------------------------------------------- local network devices
# Scoped to the machine's own subnet only.

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def local_subnet_hosts(local_ip):
    parts = local_ip.split(".")
    base = ".".join(parts[:3])
    return [f"{base}.{i}" for i in range(1, 255)]


def _ping_once(ip):
    system = platform.system().lower()
    count_flag = "-n" if system == "windows" else "-c"
    timeout_flag = "-w" if system == "windows" else "-W"
    timeout_val = "300" if system == "windows" else "1"
    cmd = ["ping", count_flag, "1", timeout_flag, timeout_val, ip]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=2)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _read_arp_table():
    table = {}
    try:
        r = subprocess.run(["arp", "-a"], capture_output=True, timeout=10, text=True)
    except (OSError, subprocess.TimeoutExpired):
        return table
    for line in r.stdout.splitlines():
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}).{0,20}?([0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5})", line)
        if m:
            table[m.group(1)] = m.group(2).upper().replace("-", ":")
    return table


OUI_HINTS = {
    "00:1A:11": "Google", "F4:F5:D8": "Google", "DC:A6:32": "Raspberry Pi",
    "B8:27:EB": "Raspberry Pi", "3C:5A:B4": "Google", "A4:C3:F0": "Intel",
    "00:17:88": "Philips Hue", "EC:FA:BC": "Espressif (IoT)", "AC:67:B2": "Espressif (IoT)",
    "00:0C:29": "VMware VM", "08:00:27": "VirtualBox VM", "00:50:56": "VMware VM",
    "FC:A1:3E": "Apple", "A8:51:AB": "Apple", "DC:A9:04": "Apple", "F0:18:98": "Apple",
    "00:1B:63": "Apple", "3C:D0:F8": "Apple", "B8:63:4D": "Apple",
}


def guess_vendor(mac):
    return OUI_HINTS.get(mac[:8].upper(), "")


def scan_local_network(max_workers=100, progress_cb=None, probe_ports=False):
    """
    Ping-sweep the local /24, read the ARP cache, optionally probe a couple
    of common ports per device (quick, local-only — not a remote scan).
    """
    local_ip = get_local_ip()
    hosts = local_subnet_hosts(local_ip)
    total = len(hosts)
    done = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(_ping_once, h): h for h in hosts}
        for f in concurrent.futures.as_completed(futures):
            f.result()
            done += 1
            if progress_cb:
                progress_cb(done, total)

    arp = _read_arp_table()
    devices = []
    prefix = ".".join(local_ip.split(".")[:3])
    for ip, mac in arp.items():
        if not ip.startswith(prefix):
            continue
        devices.append({
            "ip": ip, "mac": mac, "vendor": guess_vendor(mac),
            "is_self": ip == local_ip, "hostname": reverse_dns(ip),
        })
    if not any(d["ip"] == local_ip for d in devices):
        devices.append({"ip": local_ip, "mac": "(this device)", "vendor": "",
                        "is_self": True, "hostname": reverse_dns(local_ip)})
    devices.sort(key=lambda d: tuple(int(p) for p in d["ip"].split(".")))

    if probe_ports:
        quick_ports = [22, 80, 443, 3389, 445, 8080]
        for d in devices:
            d["open_ports"] = port_scan(d["ip"], quick_ports)
    return devices


def diff_devices(previous, current):
    prev_ips = {d["ip"] for d in previous}
    curr_ips = {d["ip"] for d in current}
    new = [d for d in current if d["ip"] not in prev_ips]
    gone = [d for d in previous if d["ip"] not in curr_ips]
    return new, gone


# ---------------------------------------------------------------- full lookup / export

def full_lookup(target, include_ports=False, ports_list=None, include_ssl=False,
                 include_banner=False, include_traceroute=False, include_threat=False,
                 no_ping=False, cfg=None):
    ip, was_hostname = resolve(target)
    result = {"query": target, "ip": ip}
    if was_hostname:
        result["resolved_from_hostname"] = True

    private = is_private(ip)
    result["private_or_local"] = private
    result["reverse_dns"] = reverse_dns(ip)

    if not private:
        geo = geo_lookup(ip)
        result["geolocation"] = geo
        whois_text = whois_lookup(ip)
        if whois_text:
            result["whois"] = whois_text
        if include_threat:
            result["threat_intel"] = full_threat_intel(ip, cfg or load_config())
    else:
        result["note"] = "Private/loopback/link-local — public lookups skipped."

    if not no_ping:
        result["ping"] = ping(ip)

    open_ports = []
    if include_ports:
        ports = ports_list or sorted(COMMON_PORTS)
        open_ports = port_scan(ip, ports)
        result["open_ports"] = [{"port": p, "service": COMMON_PORTS.get(p, "unknown")} for p in open_ports]

    if include_ssl:
        ssl_port = 443 if (not open_ports or 443 in open_ports) else open_ports[0]
        result["tls_certificate"] = ssl_cert_info(ip, ssl_port)

    if include_banner:
        web_port = 80 if (not open_ports or 80 in open_ports) else open_ports[0]
        result["http_banner"] = http_banner(ip, web_port)

    if include_traceroute:
        result["traceroute"] = traceroute(ip)

    return result


def export_csv(results, path):
    """results: list of full_lookup() dicts -> flat summary CSV."""
    rows = []
    for r in results:
        geo = r.get("geolocation") or {}
        net = {}
        if geo:
            net = {"isp": geo.get("isp"), "asn": geo.get("as"), "proxy": geo.get("proxy"),
                   "hosting": geo.get("hosting"), "mobile": geo.get("mobile")}
        ping_res = r.get("ping", {})
        threat = r.get("threat_intel", {})
        abuse = threat.get("abuseipdb", {}) if threat else {}
        rows.append({
            "query": r.get("query"), "ip": r.get("ip"),
            "reverse_dns": r.get("reverse_dns"),
            "country": geo.get("country"), "city": geo.get("city"),
            "isp": net.get("isp"), "asn": net.get("asn"),
            "proxy_vpn": net.get("proxy"), "hosting": net.get("hosting"), "mobile": net.get("mobile"),
            "reachable": ping_res.get("reachable"), "avg_ms": ping_res.get("avg_ms"),
            "open_ports": ";".join(str(p["port"]) for p in r.get("open_ports", [])),
            "abuse_score_pct": abuse.get("abuse_score_pct"),
        })
    fieldnames = list(rows[0].keys()) if rows else []
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


# ---------------------------------------------------------------- CLI printing

def print_result(result, args):
    print(f"\n=== {result['query']} ===")
    print(f"IP:              {result['ip']}")
    if result.get("resolved_from_hostname"):
        print(f"(resolved from hostname '{result['query']}')")
    print(f"Reverse DNS:     {result['reverse_dns'] or '(none)'}")

    if result.get("private_or_local"):
        print(f"\n{result['note']}")
    else:
        geo = result.get("geolocation")
        if geo:
            loc = ", ".join(filter(None, [geo.get("city"), geo.get("regionName"), geo.get("country")]))
            print(f"Location:        {loc or '(unknown)'}")
            print(f"Continent:       {geo.get('continent')}")
            print(f"Timezone:        {geo.get('timezone')} (UTC offset {geo.get('offset')}s)")
            print(f"Coordinates:     {geo.get('lat')}, {geo.get('lon')}")
            print(f"Currency:        {geo.get('currency')}")
            print(f"ISP:             {geo.get('isp')}")
            print(f"Org:             {geo.get('org')}")
            print(f"ASN:             {geo.get('as')} ({geo.get('asname')})")
            print(f"Mobile network:  {geo.get('mobile')}")
            print(f"Proxy/VPN:       {geo.get('proxy')}")
            print(f"Datacenter/host: {geo.get('hosting')}")
        else:
            print("Location:        (lookup failed or rate-limited)")

        if "whois" in result:
            print("\nWHOIS (filtered):")
            print(result["whois"])

        if "threat_intel" in result:
            t = result["threat_intel"]
            print("\nThreat Intel:")
            ab = t["abuseipdb"]
            if ab.get("configured"):
                print(f"  AbuseIPDB:     score {ab.get('abuse_score_pct')}% "
                      f"({ab.get('total_reports')} reports)" if "error" not in ab else f"  AbuseIPDB:     error: {ab['error']}")
            else:
                print(f"  AbuseIPDB:     {ab['note']}")
            vt = t["virustotal"]
            if vt.get("configured"):
                if "error" not in vt:
                    print(f"  VirusTotal:    {vt['malicious']} malicious / {vt['suspicious']} suspicious "
                          f"/ {vt['harmless']} harmless (vendor verdicts)")
                else:
                    print(f"  VirusTotal:    error: {vt['error']}")
            else:
                print(f"  VirusTotal:    {vt['note']}")
            sh = t["shodan"]
            if sh.get("configured"):
                if "error" not in sh:
                    print(f"  Shodan:        ports {sh.get('open_ports')} | org {sh.get('org')} | os {sh.get('os')}")
                    if sh.get("vulns"):
                        print(f"                 known CVEs: {', '.join(sh['vulns'][:10])}")
                else:
                    print(f"  Shodan:        error: {sh['error']}")
            else:
                print(f"  Shodan:        {sh['note']}")

    if "ping" in result:
        p = result["ping"]
        status = "reachable" if p.get("reachable") else "no reply"
        extra = f" (avg {p['avg_ms']}ms)" if p.get("avg_ms") else ""
        print(f"\nPing:            {status}{extra}")

    if "open_ports" in result:
        print("\nOpen ports (only scan systems you own or have permission to test):")
        if result["open_ports"]:
            for o in result["open_ports"]:
                print(f"  {o['port']:<6} {o['service']}")
        else:
            print("  none found in the scanned set")

    if "tls_certificate" in result:
        c = result["tls_certificate"]
        print("\nTLS Certificate:")
        if "error" in c:
            print(f"  {c['error']}")
        else:
            print(f"  Subject:       {c.get('subject_cn')}")
            print(f"  Issuer:        {c.get('issuer_cn')} ({c.get('issuer_org')})")
            print(f"  Valid:         {c.get('not_before')}  ->  {c.get('not_after')}")
            if c.get("san"):
                print(f"  Alt names:     {', '.join(c['san'][:10])}")
            print(f"  Protocol:      {c.get('protocol')}  Cipher: {c.get('cipher')}")

    if "http_banner" in result:
        b = result["http_banner"]
        print("\nHTTP Banner:")
        if "error" in b:
            print(f"  {b['error']}")
        else:
            print(f"  Status:        {b.get('status')}")
            print(f"  Server:        {b.get('server')}")
            print(f"  Powered-by:    {b.get('powered_by')}")
            print(f"  Title:         {b.get('title')}")

    if "traceroute" in result:
        t = result["traceroute"]
        print("\nTraceroute:")
        if "error" in t:
            print(f"  {t['error']}")
        else:
            for h in t["hops"]:
                print(f"  {h['hop']:>3}  {h['ip']}")

    print()


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Look up public info about an IP address or hostname.")
    ap.add_argument("target", nargs="?", help="IP address or hostname")
    ap.add_argument("--json", action="store_true", help="output as JSON")
    ap.add_argument("--no-ping", action="store_true", help="skip ping check")
    ap.add_argument("--ports", action="store_true",
                     help="scan common ports — only use on systems you own or have permission to test")
    ap.add_argument("--ports-list", help="comma-separated ports to scan instead of the common set")
    ap.add_argument("--ssl", action="store_true", help="inspect TLS certificate (port 443 or first open port)")
    ap.add_argument("--banner", action="store_true", help="grab HTTP server banner/title")
    ap.add_argument("--traceroute", action="store_true", help="run a traceroute to the target")
    ap.add_argument("--threat", action="store_true",
                     help="query AbuseIPDB / VirusTotal / Shodan (needs API keys in config.json)")
    ap.add_argument("--devices", action="store_true",
                     help="discover devices on YOUR local network (ignores 'target')")
    ap.add_argument("--probe-device-ports", action="store_true",
                     help="with --devices, quick-check a few common ports per device")
    ap.add_argument("--batch", metavar="FILE", help="file with one IP/hostname per line")
    ap.add_argument("--csv", metavar="FILE", help="export results (single or batch) to CSV")
    args = ap.parse_args()

    cfg = load_config()

    if args.devices:
        print("Scanning local network for devices (this can take ~10-20s)...\n")
        devices = scan_local_network(probe_ports=args.probe_device_ports)
        if args.json:
            print(json.dumps(devices, indent=2))
        else:
            for d in devices:
                tag = " (this device)" if d["is_self"] else ""
                vendor = f" — {d['vendor']}" if d["vendor"] else ""
                host = f"  {d['hostname']}" if d.get("hostname") else ""
                ports = f"  open: {d['open_ports']}" if d.get("open_ports") else ""
                print(f"{d['ip']:<16} {d['mac']:<18}{vendor}{tag}{host}{ports}")
            print(f"\n{len(devices)} device(s) found.")
        return

    targets = []
    if args.batch:
        with open(args.batch, encoding="utf-8") as f:
            targets = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    elif args.target:
        targets = [args.target]
    else:
        sys.exit("Provide a target IP/hostname, or use --devices / --batch FILE.")

    ports_list = [int(p) for p in args.ports_list.split(",")] if args.ports_list else None
    results = []
    for t in targets:
        res = full_lookup(
            t, include_ports=args.ports or bool(ports_list), ports_list=ports_list,
            include_ssl=args.ssl, include_banner=args.banner,
            include_traceroute=args.traceroute, include_threat=args.threat,
            no_ping=args.no_ping, cfg=cfg,
        )
        results.append(res)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print_result(res, args)

    if args.csv:
        export_csv(results, args.csv)
        print(f"\nCSV written to {args.csv}")


if __name__ == "__main__":
    main()
