#!/usr/bin/env python3
"""
threat_watcher_engine.py — heuristic file-threat detection, quarantine, and
VirusTotal hash lookup (optional). Used by threat_watcher_gui.py.

IMPORTANT, read this: this is a heuristic helper, not a real antivirus engine.
It looks for *patterns* commonly seen in malicious downloads (double
extensions, Windows "downloaded from the internet" flag + executable,
suspicious script content, macro-enabled Office docs, etc.) and can check a
file's hash against VirusTotal if you provide a free API key. It will miss
real malware and will sometimes flag legitimate files. Don't rely on it as
your only protection — keep Windows Defender (or another real AV) enabled.

Nothing here is uploaded anywhere except, if you add a VirusTotal API key,
a SHA-256 hash of a flagged file (not its content) to ask "has anyone else
already seen this file and called it malicious".
"""
import hashlib
import json
import os
import re
import shutil
import time
import urllib.error
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(SCRIPT_DIR, "config.json")
QUARANTINE_DIR = os.path.join(SCRIPT_DIR, "quarantine")
QUARANTINE_LOG = os.path.join(QUARANTINE_DIR, "_log.json")

DANGEROUS_EXTS = {
    ".exe", ".scr", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".hta", ".ps1", ".msi", ".jar", ".com", ".cpl", ".msc",
}
MACRO_EXTS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".iso"}  # not dangerous alone, noted only
COMMON_DOC_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
                    ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".txt"}

SUSPICIOUS_KEYWORDS = ("crack", "keygen", "loader", "injector", "patcher",
                        "activator", "warez", "nulled")

SCRIPT_CONTENT_PATTERNS = [
    (r"-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", "encoded PowerShell payload", 4),
    (r"-w(indowstyle)?\s+hidden|-win\s+hidden", "hides its window", 2),
    (r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|\biex\b|invoke-expression",
     "downloads/executes more code", 4),
    (r"\bmshta\b", "uses mshta (common malware loader trick)", 3),
    (r"regsvr32.*(/i:|scrobj)", "regsvr32 script abuse", 3),
    (r"certutil.*-urlcache|bitsadmin.*/transfer", "LOLBin-based download", 3),
    (r"\b(wscript\.shell|activexobject)\b", "scripting shell access", 2),
    (r"add-mppreference.*-exclusionpath|set-mppreference.*disable", "tries to disable Defender", 5),
    (r"vssadmin.*delete.*shadows|wbadmin.*delete", "deletes backups/shadow copies", 5),
]


# ---------------------------------------------------------------- config

def load_vt_key():
    for p in (CONFIG_PATH,):
        if os.path.isfile(p):
            try:
                with open(p, encoding="utf-8") as f:
                    return json.load(f).get("virustotal", "")
            except (OSError, json.JSONDecodeError):
                pass
    return os.environ.get("VIRUSTOTAL_API_KEY", "")


# ---------------------------------------------------------------- heuristics

def _split_exts(filename):
    """Return list of lowercase extensions, e.g. 'invoice.pdf.exe' -> ['.pdf', '.exe']."""
    parts = filename.split(".")
    if len(parts) < 2:
        return []
    return ["." + p.lower() for p in parts[1:]]


def _zone_identifier(path):
    """Read the NTFS 'Zone.Identifier' alternate data stream Windows adds to
    internet downloads. Returns the ZoneId int (3 = Internet) or None."""
    ads_path = path + ":Zone.Identifier"
    try:
        with open(ads_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        m = re.search(r"ZoneId\s*=\s*(\d+)", content)
        return int(m.group(1)) if m else None
    except OSError:
        return None


def _read_text_safely(path, max_bytes=200_000):
    try:
        with open(path, "rb") as f:
            raw = f.read(max_bytes)
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def sha256_of(path, max_bytes=50_000_000):
    """Hash up to max_bytes; skip hashing (and VT lookup) for huge files."""
    try:
        size = os.path.getsize(path)
        if size > max_bytes:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def virustotal_hash_lookup(file_hash, api_key, timeout=8):
    if not api_key or not file_hash:
        return None
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    req = urllib.request.Request(url, headers={"x-apikey": api_key})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP {e.code}"} if e.code != 404 else {"not_found": True}
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as e:
        return {"error": str(e)}
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "total": sum(stats.values()) if stats else 0,
    }


def analyze_file(path, vt_api_key=None, check_vt=False):
    """
    Returns {score, level, flags, hash, vt} for a single file.
    Non-destructive — only reads.
    """
    filename = os.path.basename(path)
    exts = _split_exts(filename)
    ext = exts[-1] if exts else ""
    score = 0
    flags = []

    if ext in DANGEROUS_EXTS:
        score += 2
        flags.append(f"executable/script type ({ext})")

    if len(exts) >= 2 and exts[-1] in DANGEROUS_EXTS and exts[-2] in COMMON_DOC_EXTS:
        score += 4
        combo = "".join(exts[-2:])  # exts already carry their own leading dots
        flags.append(f"double extension disguise ('{combo}' looks like a document but runs as {ext})")

    if ext in MACRO_EXTS:
        score += 2
        flags.append("macro-enabled Office document")

    zone = _zone_identifier(path)
    if zone == 3 and ext in DANGEROUS_EXTS:
        score += 2
        flags.append("downloaded from the internet AND executable")

    lower_name = filename.lower()
    if any(kw in lower_name for kw in SUSPICIOUS_KEYWORDS):
        score += 1
        flags.append("filename suggests cracked/pirated software")

    if re.search(r"^[a-f0-9]{16,32}\.(exe|dll|scr)$", lower_name):
        score += 2
        flags.append("randomized hex filename (common malware pattern)")

    if ext in (".js", ".jse", ".vbs", ".vbe", ".wsf", ".ps1", ".hta", ".bat", ".cmd"):
        content = _read_text_safely(path)
        for pattern, label, pts in SCRIPT_CONTENT_PATTERNS:
            if re.search(pattern, content, re.I):
                score += pts
                flags.append(label)

    file_hash = sha256_of(path)
    vt_result = None
    if check_vt and file_hash and vt_api_key:
        vt_result = virustotal_hash_lookup(file_hash, vt_api_key)
        if vt_result and not vt_result.get("error") and not vt_result.get("not_found"):
            if vt_result.get("malicious", 0) > 0:
                score += 6
                flags.append(f"VirusTotal: {vt_result['malicious']}/{vt_result['total']} vendors flag this as malicious")
            elif vt_result.get("suspicious", 0) > 0:
                score += 2
                flags.append(f"VirusTotal: {vt_result['suspicious']}/{vt_result['total']} vendors flag this as suspicious")

    level = "HIGH" if score >= 6 else "MEDIUM" if score >= 3 else "LOW" if score >= 1 else "CLEAN"
    return {"path": path, "name": filename, "score": score, "level": level,
            "flags": flags, "hash": file_hash, "vt": vt_result}


# ---------------------------------------------------------------- quarantine

def _ensure_quarantine_dir():
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    if not os.path.isfile(QUARANTINE_LOG):
        with open(QUARANTINE_LOG, "w", encoding="utf-8") as f:
            json.dump([], f)


def _load_quarantine_log():
    _ensure_quarantine_dir()
    try:
        with open(QUARANTINE_LOG, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return []


def _save_quarantine_log(entries):
    with open(QUARANTINE_LOG, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)


def quarantine_file(path, reason_flags, score):
    """Move the file into the quarantine folder. Returns the new path, or None on failure."""
    _ensure_quarantine_dir()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    safe_name = f"{stamp}__{os.path.basename(path)}"
    dest = os.path.join(QUARANTINE_DIR, safe_name)
    try:
        shutil.move(path, dest)
    except OSError as e:
        return None, str(e)
    entries = _load_quarantine_log()
    entries.append({
        "quarantined_name": safe_name, "quarantined_path": dest,
        "original_path": path, "score": score, "flags": reason_flags,
        "timestamp": stamp,
    })
    _save_quarantine_log(entries)
    return dest, None


def list_quarantine():
    return _load_quarantine_log()


def restore_file(quarantined_name):
    entries = _load_quarantine_log()
    entry = next((e for e in entries if e["quarantined_name"] == quarantined_name), None)
    if not entry:
        return False, "not found in quarantine log"
    src = entry["quarantined_path"]
    dest = entry["original_path"]
    try:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if os.path.exists(dest):
            dest = dest + ".restored"
        shutil.move(src, dest)
    except OSError as e:
        return False, str(e)
    entries.remove(entry)
    _save_quarantine_log(entries)
    return True, dest


def delete_permanently(quarantined_name):
    entries = _load_quarantine_log()
    entry = next((e for e in entries if e["quarantined_name"] == quarantined_name), None)
    if not entry:
        return False, "not found in quarantine log"
    try:
        os.remove(entry["quarantined_path"])
    except OSError as e:
        return False, str(e)
    entries.remove(entry)
    _save_quarantine_log(entries)
    return True, None
