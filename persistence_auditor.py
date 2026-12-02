#!/usr/bin/env python3
"""
Persistence Auditor for Windows (read-only, defensive).

Enumerates common autostart locations, scores each entry for suspicious traits,
and can save/compare baselines so you can spot new persistence over time.

Checked locations:
  - Registry Run / RunOnce keys (HKLM, HKCU, Wow6432Node)
  - Winlogon Shell / Userinit values
  - Startup folders (per-user and all-users)
  - Scheduled tasks
  - Auto-start services

No third-party packages required. Run from an elevated prompt for full coverage.

Examples:
  python persistence_auditor.py
  python persistence_auditor.py --show-all
  python persistence_auditor.py --save-baseline baseline.json
  python persistence_auditor.py --diff baseline.json
  python persistence_auditor.py --json report.json
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field, asdict

if sys.platform != "win32":
    sys.exit("This tool only runs on Windows.")

import winreg  # noqa: E402

# ---------------------------------------------------------------- data model

@dataclass
class Entry:
    source: str          # Registry, Startup Folder, Scheduled Task, Service, Winlogon
    location: str        # where it was found
    name: str
    command: str
    exe: str = ""
    exists: bool = True
    signature: str = "n/a"
    signer: str = ""
    score: int = 0
    flags: list = field(default_factory=list)

    @property
    def key(self):
        return f"{self.source}|{self.location}|{self.name}|{self.command}"

    @property
    def level(self):
        if self.score >= 5:
            return "HIGH"
        if self.score >= 3:
            return "MEDIUM"
        if self.score >= 1:
            return "LOW"
        return "INFO"


# ---------------------------------------------------------------- helpers

def ps_json(script):
    """Run PowerShell, return parsed JSON as a list."""
    wrapped = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", wrapped],
            capture_output=True, timeout=180,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = r.stdout.decode("utf-8", errors="replace").strip()
    if not out:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else [data]


def extract_exe(cmd):
    """Pull the executable/script path out of a command line."""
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


# ---------------------------------------------------------------- collectors

RUN_KEYS = [
    (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
]


def collect_registry():
    for hive, hive_name, subkey in RUN_KEYS:
        try:
            key = winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ)
        except OSError:
            continue
        with key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                yield Entry("Registry", f"{hive_name}\\{subkey}", name, str(value))


def collect_winlogon():
    subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    defaults = {"shell": "explorer.exe", "userinit": r"c:\windows\system32\userinit.exe,"}
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ)
    except OSError:
        return
    with key:
        for val in ("Shell", "Userinit"):
            try:
                data, _ = winreg.QueryValueEx(key, val)
            except OSError:
                continue
            e = Entry("Winlogon", f"HKLM\\{subkey}", val, str(data))
            if str(data).strip().lower() != defaults[val.lower()]:
                e.score += 4
                e.flags.append("non-default Winlogon value")
            yield e


def collect_startup_folders():
    folders = [
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\StartUp"),
    ]
    for folder in folders:
        if not os.path.isdir(folder):
            continue
        for fname in os.listdir(folder):
            if fname.lower() == "desktop.ini":
                continue
            full = os.path.join(folder, fname)
            yield Entry("Startup Folder", folder, fname, full)


def collect_tasks(include_all):
    script = (
        "Get-ScheduledTask | ForEach-Object { $t=$_; foreach($a in $t.Actions){ "
        "[pscustomobject]@{Name=$t.TaskName;Path=$t.TaskPath;State=[string]$t.State;"
        "Exec=$a.Execute;Args=$a.Arguments} } } | ConvertTo-Json -Compress"
    )
    for t in ps_json(script):
        path = t.get("Path") or "\\"
        if not include_all and path.lower().startswith("\\microsoft\\windows"):
            continue
        exe = t.get("Exec") or ""
        if not exe:
            continue
        cmd = f'{exe} {t.get("Args") or ""}'.strip()
        yield Entry("Scheduled Task", path, t.get("Name", "?"), cmd)


def collect_services(include_all):
    script = (
        "Get-CimInstance Win32_Service | Select-Object Name,DisplayName,PathName,"
        "StartMode,State,StartName | ConvertTo-Json -Compress"
    )
    for s in ps_json(script):
        if not include_all and s.get("StartMode") != "Auto":
            continue
        if not s.get("PathName"):
            continue
        yield Entry("Service", f'{s.get("StartMode")} / runs as {s.get("StartName")}',
                    s.get("Name", "?"), s["PathName"])


# ---------------------------------------------------------------- analysis

SUSPICIOUS_DIRS = re.compile(r"\\(temp|downloads|users\\public|\$recycle\.bin|perflogs)\\", re.I)
USER_WRITABLE = re.compile(r"\\appdata\\|\\programdata\\", re.I)
SCRIPT_EXT = (".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".scr")

CMD_PATTERNS = [
    (r"-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", "encoded PowerShell", 3),
    (r"-w(indowstyle)?\s+hidden|-win\s+hidden", "hidden window", 2),
    (r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|\biex\b|invoke-expression", "download/exec cradle", 3),
    (r"\bmshta\b", "mshta usage", 3),
    (r"regsvr32.*(/i:|scrobj)", "regsvr32 script abuse", 3),
    (r"certutil.*-urlcache|bitsadmin.*/transfer", "LOLBin download", 3),
    (r"https?://", "URL in command", 2),
    (r"\\\\[^\\]+\\", "UNC/network path", 1),
    (r"\b(wscript|cscript)\b", "script host", 1),
]


def check_signatures(entries):
    paths = sorted({e.exe for e in entries if e.exe and e.exists and os.path.isfile(e.exe)})
    if not paths:
        return
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump(paths, f)
        tmp = f.name
    try:
        script = (
            f"$p=@(Get-Content -Raw -Encoding UTF8 -LiteralPath '{tmp}' | ConvertFrom-Json); "
            "$p | ForEach-Object { $s=Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue; "
            "[pscustomobject]@{Path=$_;Status=[string]$s.Status;Signer=[string]$s.SignerCertificate.Subject} } "
            "| ConvertTo-Json -Compress"
        )
        results = {r["Path"].lower(): r for r in ps_json(script)}
    finally:
        os.unlink(tmp)
    for e in entries:
        r = results.get(e.exe.lower())
        if not r:
            continue
        e.signature = r["Status"]
        m = re.search(r"CN=([^,]+)", r.get("Signer", ""))
        e.signer = m.group(1).strip('"') if m else ""
        if r["Status"] == "NotSigned":
            e.score += 2
            e.flags.append("unsigned")
        elif r["Status"] != "Valid":
            e.score += 3
            e.flags.append(f"signature problem ({r['Status']})")


def analyze(entries, sigs=True):
    for e in entries:
        cmd = os.path.expandvars(e.command)
        e.exe = extract_exe(cmd)
        if e.exe and not os.path.isabs(e.exe):
            resolved = shutil.which(e.exe)
            if resolved:
                e.exe = resolved
        e.exists = bool(e.exe) and os.path.exists(e.exe)

        if e.exe and not e.exists:
            e.score += 2
            e.flags.append("target missing (stale or hijack candidate)")
        if SUSPICIOUS_DIRS.search(e.exe):
            e.score += 3
            e.flags.append("runs from temp/downloads/public")
        elif USER_WRITABLE.search(e.exe):
            e.score += 1
            e.flags.append("runs from user-writable location")
        if e.exe.lower().endswith(SCRIPT_EXT):
            e.score += 1
            e.flags.append("script file")
        for pattern, label, pts in CMD_PATTERNS:
            if re.search(pattern, cmd, re.I):
                e.score += pts
                e.flags.append(label)
    if sigs:
        check_signatures(entries)


# ---------------------------------------------------------------- output

COLORS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[96m", "INFO": "\033[90m"}
RESET = "\033[0m"


def print_entries(entries, show_all):
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    shown = [e for e in entries if show_all or e.level != "INFO"]
    shown.sort(key=lambda e: (order[e.level], -e.score, e.source, e.name))
    for e in shown:
        c = COLORS[e.level]
        print(f"{c}[{e.level:<6}]{RESET} {e.source}: {e.name}  (score {e.score})")
        print(f"          where:   {e.location}")
        print(f"          command: {e.command}")
        if e.signer or e.signature != "n/a":
            print(f"          signed:  {e.signature}{' by ' + e.signer if e.signer else ''}")
        if e.flags:
            print(f"          flags:   {', '.join(e.flags)}")
        print()
    counts = {lvl: sum(1 for e in entries if e.level == lvl) for lvl in order}
    print("Summary: " + "  ".join(f"{COLORS[k]}{k}={v}{RESET}" for k, v in counts.items())
          + f"  (total {len(entries)})")


def to_dict(e):
    d = asdict(e)
    d["key"] = e.key
    d["level"] = e.level
    return d


def print_diff(entries, baseline_path):
    with open(baseline_path, encoding="utf-8") as f:
        old = {d["key"]: d for d in json.load(f)}
    new = {e.key: e for e in entries}
    added = [new[k] for k in new if k not in old]
    removed = [old[k] for k in old if k not in new]
    print(f"\n=== Diff vs {baseline_path} ===")
    print(f"{len(added)} new, {len(removed)} removed\n")
    for e in added:
        print(f"{COLORS['HIGH']}+ NEW{RESET} [{e.level}] {e.source}: {e.name}\n    {e.command}")
        if e.flags:
            print(f"    flags: {', '.join(e.flags)}")
    for d in removed:
        print(f"- GONE {d['source']}: {d['name']}\n    {d['command']}")


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Read-only Windows persistence auditor.")
    ap.add_argument("--all", action="store_true",
                    help="include Microsoft scheduled tasks and non-auto services")
    ap.add_argument("--show-all", action="store_true", help="also print score-0 (INFO) entries")
    ap.add_argument("--no-sig", action="store_true", help="skip Authenticode checks (faster)")
    ap.add_argument("--json", metavar="FILE", help="write full results as JSON")
    ap.add_argument("--save-baseline", metavar="FILE", help="save results as a baseline")
    ap.add_argument("--diff", metavar="FILE", help="compare against a saved baseline")
    args = ap.parse_args()

    if os.name == "nt":
        os.system("")  # enable ANSI colors in the console

    print("Scanning autostart locations...\n")
    entries = []
    entries += list(collect_registry())
    entries += list(collect_winlogon())
    entries += list(collect_startup_folders())
    entries += list(collect_tasks(args.all))
    entries += list(collect_services(args.all))

    analyze(entries, sigs=not args.no_sig)
    print_entries(entries, args.show_all)

    payload = [to_dict(e) for e in entries]
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        print(f"\nReport written to {args.json}")
    if args.save_baseline:
        with open(args.save_baseline, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        print(f"Baseline saved to {args.save_baseline}")
    if args.diff:
        print_diff(entries, args.diff)


if __name__ == "__main__":
    main()
