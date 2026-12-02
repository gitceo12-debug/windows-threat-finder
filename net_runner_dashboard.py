#!/usr/bin/env python3
"""
NET::RUNNER — unified command center.

One cyberpunk dashboard tying together every tool built in this project:
  - HOME              quick stats + one-click full system check
  - IP RECON          IP/hostname lookup: geo, ASN, WHOIS, ports, TLS, banner,
                       traceroute, threat intel
  - LOCAL NETWORK     device sweep of your own subnet, auto-refresh, alerts
  - PERSISTENCE AUDIT Windows startup-location scanner (read-only)
  - THREAT WATCH      watches folders for new files, quarantines suspicious
                       ones, pops an animated corner toast
  - SETTINGS          API keys (AbuseIPDB / VirusTotal / Shodan), quarantine
                       folder, about

Requires, in the same folder:
  ip_info.py, persistence_auditor.py, threat_watcher_engine.py,
  threat_watcher_gui.py

Run:
    python net_runner_dashboard.py

Everything here is read-only reconnaissance / local-machine defense. It does
not touch, scan, or act on systems you don't own.
"""
import json
import os
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox

import ip_info
import persistence_auditor as pa
import threat_watcher_engine as twe
import threat_watcher_gui as twg

# ---------------------------------------------------------------- palette

BG = "#05060a"
PANEL = "#0b0e16"
SIDEBAR = "#0a0c13"
NEON_GREEN = "#39ff14"
NEON_CYAN = "#00e5ff"
NEON_MAGENTA = "#ff2bd6"
NEON_YELLOW = "#f6ff00"
NEON_RED = "#ff3b3b"
DIM = "#4a5568"

MONO = ("Consolas", 11)
MONO_BOLD = ("Consolas", 11, "bold")
MONO_SMALL = ("Consolas", 9)
TITLE_FONT = ("Consolas", 20, "bold")

NAV_ITEMS = ["HOME", "IP RECON", "LOCAL NETWORK", "PERSISTENCE AUDIT", "THREAT WATCH", "SETTINGS"]


# ---------------------------------------------------------------- shared widgets

class NeonButton(tk.Label):
    def __init__(self, parent, text, command, fg=NEON_GREEN, small=False, wide=False):
        font = MONO_SMALL if small else MONO_BOLD
        super().__init__(parent, text=text, fg=fg, bg=BG, font=font, cursor="hand2",
                          padx=10, pady=5 if not small else 3,
                          highlightthickness=1, highlightbackground=fg,
                          anchor="w" if wide else "center")
        self._fg = fg
        self._text_normal = text
        self.bind("<Button-1>", lambda e: command())
        self.bind("<Enter>", lambda e: self.configure(bg="#111827"))
        self.bind("<Leave>", lambda e: self.configure(bg=BG))

    def set_text(self, text):
        self.configure(text=text)


class OutputBox(tk.Text):
    """A styled, read-only, tag-colored text panel used across tabs."""

    def __init__(self, parent, height=20):
        frame_border = tk.Frame(parent, bg=NEON_GREEN)
        frame_border.pack(fill="both", expand=True, padx=0, pady=0)
        inner = tk.Frame(frame_border, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        super().__init__(inner, bg=PANEL, fg=NEON_GREEN, insertbackground=NEON_GREEN,
                          font=MONO, relief="flat", wrap="word", padx=12, pady=10, height=height)
        self.pack(fill="both", expand=True)
        self.configure(state="disabled")
        self.tag_config("heading", foreground=NEON_MAGENTA, font=MONO_BOLD)
        self.tag_config("value", foreground=NEON_GREEN)
        self.tag_config("dim", foreground=DIM)
        self.tag_config("warn", foreground=NEON_YELLOW)
        self.tag_config("err", foreground=NEON_RED)
        self.tag_config("alert", foreground=NEON_RED, font=MONO_BOLD)

    def write(self, text, tag=None):
        self.configure(state="normal")
        self.insert("end", text, tag)
        self.configure(state="disabled")
        self.see("end")

    def clear(self):
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.configure(state="disabled")


def section_title(parent, text):
    tk.Label(parent, text=text, fg=NEON_GREEN, bg=BG, font=("Consolas", 16, "bold")).pack(
        anchor="w", padx=20, pady=(16, 8))


# ================================================================== HOME

class HomePanel(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=BG)
        self.app = app
        section_title(self, "HOME // SYSTEM OVERVIEW")

        stats_row = tk.Frame(self, bg=BG)
        stats_row.pack(fill="x", padx=20, pady=(0, 10))
        self.stat_labels = {}
        for key, label in [("persistence_high", "PERSISTENCE: HIGH"),
                            ("devices", "DEVICES ON LAN"),
                            ("threats", "THREATS CAUGHT"),
                            ("quarantine", "IN QUARANTINE")]:
            card = tk.Frame(stats_row, bg=PANEL, highlightthickness=1,
                             highlightbackground=NEON_GREEN)
            card.pack(side="left", padx=(0, 10), fill="x", expand=True)
            val = tk.Label(card, text="—", fg=NEON_CYAN, bg=PANEL, font=("Consolas", 22, "bold"))
            val.pack(pady=(10, 0))
            tk.Label(card, text=label, fg=DIM, bg=PANEL, font=MONO_SMALL).pack(pady=(0, 10))
            self.stat_labels[key] = val

        btn_row = tk.Frame(self, bg=BG)
        btn_row.pack(fill="x", padx=20, pady=(4, 10))
        NeonButton(btn_row, text="[ RUN FULL SYSTEM CHECK ]", command=self.run_full_check,
                   fg=NEON_MAGENTA).pack(side="left")
        self.full_check_status = tk.Label(btn_row, text="", fg=NEON_YELLOW, bg=BG, font=MONO_SMALL)
        self.full_check_status.pack(side="left", padx=12)

        tk.Label(self, text=("Runs a quick persistence audit, sweeps your local network, and "
                              "shows a snapshot — all read-only, nothing is changed.\n"
                              "Use the tabs on the left for deep dives into any one area."),
                 fg=DIM, bg=BG, font=MONO_SMALL, justify="left", wraplength=640).pack(
            anchor="w", padx=20, pady=(0, 10))

        self.out = OutputBoxContainer(self)
        self.refresh_quarantine_stat()

    def refresh_quarantine_stat(self):
        self.stat_labels["quarantine"].configure(text=str(len(twe.list_quarantine())))

    def run_full_check(self):
        self.full_check_status.configure(text="RUNNING...")
        self.out.box.clear()
        threading.Thread(target=self._do_full_check, daemon=True).start()

    def _do_full_check(self):
        self.app.after(0, self.out.box.write, "[>] FULL SYSTEM CHECK STARTED\n\n", "warn")

        # persistence (no signature checks — faster for a quick overview)
        entries = []
        entries += list(pa.collect_registry())
        entries += list(pa.collect_winlogon())
        entries += list(pa.collect_startup_folders())
        entries += list(pa.collect_tasks(include_all=False))
        entries += list(pa.collect_services(include_all=False))
        pa.analyze(entries, sigs=False)
        high = [e for e in entries if e.level == "HIGH"]
        self.app.after(0, self._report_persistence, len(entries), high)

        # local network
        devices = ip_info.scan_local_network()
        self.app.after(0, self._report_devices, devices)

        self.app.after(0, self.full_check_status.configure, {"text": "DONE"})
        self.app.after(0, self.out.box.write, "\n[>] FULL SYSTEM CHECK COMPLETE.\n", "warn")
        self.app.after(0, self.refresh_quarantine_stat)

    def _report_persistence(self, total, high):
        self.stat_labels["persistence_high"].configure(text=str(len(high)))
        self.out.box.write(f"PERSISTENCE AUDIT: {total} autostart entries checked, "
                            f"{len(high)} HIGH-risk\n", "heading")
        for e in high[:5]:
            self.out.box.write(f"  [{e.level}] {e.source}: {e.name}\n", "alert")
        self.out.box.write("\n", None)

    def _report_devices(self, devices):
        self.stat_labels["devices"].configure(text=str(len(devices)))
        self.out.box.write(f"LOCAL NETWORK: {len(devices)} device(s) found\n\n", "heading")


class OutputBoxContainer(tk.Frame):
    """Thin wrapper so panels can `.box.write(...)` consistently."""
    def __init__(self, parent, height=16):
        super().__init__(parent, bg=BG)
        self.pack(fill="both", expand=True, padx=20, pady=(0, 16))
        self.box = OutputBox(self, height=height)


# ================================================================== IP RECON

class IPReconPanel(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=BG)
        self.app = app
        self.scanning = False
        section_title(self, "IP RECON")

        row = tk.Frame(self, bg=BG)
        row.pack(fill="x", padx=20)
        tk.Label(row, text=">", fg=NEON_YELLOW, bg=BG, font=MONO_BOLD).pack(side="left")
        self.target_var = tk.StringVar(value="8.8.8.8")
        entry = tk.Entry(row, textvariable=self.target_var, bg=PANEL, fg=NEON_CYAN,
                          insertbackground=NEON_CYAN, font=MONO_BOLD, relief="flat",
                          highlightthickness=1, highlightbackground=NEON_GREEN)
        entry.pack(side="left", fill="x", expand=True, padx=8, ipady=5)
        entry.bind("<Return>", lambda e: self.run_scan())
        self.scan_btn = NeonButton(row, text="[ RUN SCAN ]", command=self.run_scan, fg=NEON_GREEN)
        self.scan_btn.pack(side="left")

        opts = tk.Frame(self, bg=BG)
        opts.pack(fill="x", padx=20, pady=(8, 2))
        self.ports_var = tk.BooleanVar()
        self.ssl_var = tk.BooleanVar()
        self.banner_var = tk.BooleanVar()
        self.traceroute_var = tk.BooleanVar()
        self.threat_var = tk.BooleanVar()
        for text, var, color in [("PORTS", self.ports_var, NEON_MAGENTA),
                                  ("TLS CERT", self.ssl_var, NEON_CYAN),
                                  ("HTTP BANNER", self.banner_var, NEON_CYAN),
                                  ("TRACEROUTE", self.traceroute_var, NEON_YELLOW),
                                  ("THREAT INTEL", self.threat_var, NEON_RED)]:
            tk.Checkbutton(opts, text=text, variable=var, bg=BG, fg=color, selectcolor=PANEL,
                           activebackground=BG, activeforeground=color, font=MONO_SMALL,
                           relief="flat", highlightthickness=0).pack(side="left", padx=(0, 10))

        self.out = OutputBoxContainer(self)
        self.out.box.write("ENTER A TARGET AND HIT RUN SCAN.\n", "dim")

    def run_scan(self):
        if self.scanning:
            return
        target = self.target_var.get().strip()
        if not target:
            return
        self.scanning = True
        self.scan_btn.set_text("[ SCANNING... ]")
        self.out.box.clear()
        self.out.box.write(f"[>] SCANNING '{target}'...\n\n", "warn")
        threading.Thread(target=self._do_scan, args=(target,), daemon=True).start()

    def _do_scan(self, target):
        cfg = ip_info.load_config()
        try:
            result = ip_info.full_lookup(
                target, include_ports=self.ports_var.get(), include_ssl=self.ssl_var.get(),
                include_banner=self.banner_var.get(), include_traceroute=self.traceroute_var.get(),
                include_threat=self.threat_var.get(), cfg=cfg,
            )
        except SystemExit as e:
            self.app.after(0, self._done_error, str(e))
            return
        self.app.after(0, self._render, result)

    def _render(self, r):
        b = self.out.box
        b.write(f"IP:              {r['ip']}\n", "value")
        b.write(f"Reverse DNS:     {r['reverse_dns'] or '(none)'}\n\n", "value")
        if r.get("private_or_local"):
            b.write(f"{r['note']}\n", "warn")
        else:
            geo = r.get("geolocation")
            if geo:
                loc = ", ".join(filter(None, [geo.get("city"), geo.get("regionName"), geo.get("country")]))
                b.write(f"Location:        {loc}\n", "value")
                b.write(f"ISP / ASN:       {geo.get('isp')} / {geo.get('as')}\n", "value")
                flags = [x for x, v in [("MOBILE", geo.get("mobile")), ("PROXY/VPN", geo.get("proxy")),
                                         ("HOSTING", geo.get("hosting"))] if v]
                if flags:
                    b.write(f"Flags:           {', '.join(flags)}\n", "warn")
            else:
                b.write("Location:        (lookup failed — check connection)\n", "err")
            if "whois" in r:
                b.write("\nWHOIS:\n" + r["whois"] + "\n", "dim")
            if "threat_intel" in r:
                b.write("\nThreat Intel:\n", "heading")
                t = r["threat_intel"]
                for name, key in [("AbuseIPDB", "abuseipdb"), ("VirusTotal", "virustotal"), ("Shodan", "shodan")]:
                    d = t[key]
                    b.write(f"  {name}: {d.get('note') or d.get('error') or 'OK'}\n", "value")
        if "ping" in r:
            p = r["ping"]
            b.write(f"\nPing: {'reachable' if p.get('reachable') else 'no reply'}\n", "value")
        if "open_ports" in r:
            b.write(f"\nOpen ports: {[o['port'] for o in r['open_ports']] or 'none'}\n", "warn")
        if "tls_certificate" in r:
            c = r["tls_certificate"]
            b.write(f"\nTLS: {c.get('subject_cn', c.get('error'))}\n", "value")
        if "http_banner" in r:
            hb = r["http_banner"]
            b.write(f"HTTP: {hb.get('server', hb.get('error'))} — {hb.get('title')}\n", "value")
        if "traceroute" in r:
            tr = r["traceroute"]
            if "hops" in tr:
                b.write(f"\nTraceroute: {len(tr['hops'])} hops\n", "value")
        b.write("\n[>] SCAN COMPLETE.\n", "warn")
        self.scanning = False
        self.scan_btn.set_text("[ RUN SCAN ]")

    def _done_error(self, msg):
        self.out.box.write(f"[!] ERROR: {msg}\n", "err")
        self.scanning = False
        self.scan_btn.set_text("[ RUN SCAN ]")


# ================================================================== LOCAL NETWORK

class LocalNetworkPanel(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=BG)
        self.app = app
        self.scanning = False
        self.known_devices = []
        self.auto_job = None
        section_title(self, "LOCAL NETWORK")

        row = tk.Frame(self, bg=BG)
        row.pack(fill="x", padx=20)
        self.scan_btn = NeonButton(row, text="[ SCAN NETWORK ]", command=self.run_scan, fg=NEON_MAGENTA)
        self.scan_btn.pack(side="left")
        self.auto_var = tk.BooleanVar()
        tk.Checkbutton(row, text="AUTO-REFRESH (30s)", variable=self.auto_var, bg=BG, fg=NEON_GREEN,
                       selectcolor=PANEL, activebackground=BG, font=MONO_SMALL,
                       command=self._toggle_auto).pack(side="left", padx=14)

        self.out = OutputBoxContainer(self)
        self.out.box.write("SCANS ONLY THE SUBNET YOU'RE CONNECTED TO.\n", "dim")

    def run_scan(self, silent=False):
        if self.scanning:
            return
        self.scanning = True
        if not silent:
            self.scan_btn.set_text("[ SWEEPING... ]")
            self.out.box.clear()
        threading.Thread(target=self._do_scan, args=(silent,), daemon=True).start()

    def _do_scan(self, silent):
        local_ip = ip_info.get_local_ip()
        devices = ip_info.scan_local_network()
        new, gone = ip_info.diff_devices(self.known_devices, devices) if self.known_devices else ([], [])
        self.known_devices = devices
        self.app.after(0, self._render, local_ip, devices, new, gone, silent)

    def _render(self, local_ip, devices, new, gone, silent):
        b = self.out.box
        if not silent:
            b.clear()
            b.write(f"THIS DEVICE: {local_ip}\n\n", "value")
            for d in devices:
                tag = " <- THIS DEVICE" if d["is_self"] else ""
                vendor = f" [{d['vendor']}]" if d["vendor"] else ""
                b.write(f"  {d['ip']:<16} {d['mac']:<18}{vendor}{tag}\n",
                        "warn" if d["is_self"] else "value")
            b.write(f"\n{len(devices)} device(s) found.\n", "dim")
            self.scan_btn.set_text("[ SCAN NETWORK ]")
        else:
            if new:
                b.write(f"\n[!] {len(new)} NEW DEVICE(S) JOINED:\n", "alert")
                for d in new:
                    b.write(f"    {d['ip']} {d['mac']}\n", "alert")
        self.scanning = False

    def _toggle_auto(self):
        if self.auto_var.get():
            self._schedule()
        elif self.auto_job:
            self.app.after_cancel(self.auto_job)
            self.auto_job = None

    def _schedule(self):
        if not self.auto_var.get():
            return
        if not self.scanning:
            self.run_scan(silent=True)
        self.auto_job = self.app.after(30000, self._schedule)


# ================================================================== PERSISTENCE AUDIT

class PersistencePanel(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=BG)
        self.app = app
        self.scanning = False
        section_title(self, "PERSISTENCE AUDIT")

        row = tk.Frame(self, bg=BG)
        row.pack(fill="x", padx=20)
        self.run_btn = NeonButton(row, text="[ RUN AUDIT ]", command=self.run_audit, fg=NEON_MAGENTA)
        self.run_btn.pack(side="left")
        self.sig_var = tk.BooleanVar(value=True)
        tk.Checkbutton(row, text="CHECK SIGNATURES (slower, more accurate)", variable=self.sig_var,
                       bg=BG, fg=NEON_CYAN, selectcolor=PANEL, activebackground=BG,
                       font=MONO_SMALL).pack(side="left", padx=14)
        self.all_var = tk.BooleanVar(value=False)
        tk.Checkbutton(row, text="INCLUDE MICROSOFT TASKS/SERVICES", variable=self.all_var,
                       bg=BG, fg=NEON_CYAN, selectcolor=PANEL, activebackground=BG,
                       font=MONO_SMALL).pack(side="left")

        self.out = OutputBoxContainer(self)
        self.out.box.write("SCANS REGISTRY RUN KEYS, STARTUP FOLDERS, SCHEDULED TASKS, SERVICES.\n", "dim")

    def run_audit(self):
        if self.scanning:
            return
        self.scanning = True
        self.run_btn.set_text("[ SCANNING... ]")
        self.out.box.clear()
        self.out.box.write("[>] RUNNING PERSISTENCE AUDIT...\n\n", "warn")
        threading.Thread(target=self._do_audit, daemon=True).start()

    def _do_audit(self):
        entries = []
        entries += list(pa.collect_registry())
        entries += list(pa.collect_winlogon())
        entries += list(pa.collect_startup_folders())
        entries += list(pa.collect_tasks(self.all_var.get()))
        entries += list(pa.collect_services(self.all_var.get()))
        pa.analyze(entries, sigs=self.sig_var.get())
        self.app.after(0, self._render, entries)

    def _render(self, entries):
        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
        entries = [e for e in entries if e.level != "INFO"]
        entries.sort(key=lambda e: (order[e.level], -e.score))
        b = self.out.box
        for e in entries:
            tag = "alert" if e.level == "HIGH" else "warn" if e.level == "MEDIUM" else "value"
            b.write(f"[{e.level:<6}] {e.source}: {e.name}  (score {e.score})\n", tag)
            b.write(f"          {e.command}\n", "dim")
            if e.flags:
                b.write(f"          flags: {', '.join(e.flags)}\n", "dim")
        b.write(f"\n{len(entries)} flagged entrie(s).\n", "value")
        b.write("[>] AUDIT COMPLETE.\n", "warn")
        self.scanning = False
        self.run_btn.set_text("[ RUN AUDIT ]")


# ================================================================== THREAT WATCH
# Reuses the Watcher + Toast classes already built for the standalone app.

class ThreatWatchPanel(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=BG)
        self.app = app
        self.watcher = twg.Watcher(self.on_threat, self.on_scanned, self.log)
        self.folders = [self._default_downloads()]
        self.stats = {"scanned": 0, "threats": 0}

        section_title(self, "THREAT WATCH")

        row = tk.Frame(self, bg=BG)
        row.pack(fill="x", padx=20)
        self.start_btn = NeonButton(row, text="[ START WATCH ]", command=self.start_watch, fg=NEON_GREEN)
        self.start_btn.pack(side="left")
        NeonButton(row, text="[ STOP WATCH ]", command=self.stop_watch, fg=NEON_RED).pack(
            side="left", padx=(6, 0))
        tk.Label(row, text="SENSITIVITY:", fg=DIM, bg=BG, font=MONO_SMALL).pack(side="left", padx=(20, 4))
        self.sens_var = tk.StringVar(value="MEDIUM")
        for label, threshold in [("LOW", 8), ("MEDIUM", 6), ("HIGH", 4)]:
            tk.Radiobutton(row, text=label, value=label, variable=self.sens_var, bg=BG, fg=NEON_CYAN,
                           selectcolor=PANEL, activebackground=BG, font=MONO_SMALL,
                           command=lambda t=threshold: setattr(self.watcher, "auto_quarantine_threshold", t)
                           ).pack(side="left")

        folder_row = tk.Frame(self, bg=BG)
        folder_row.pack(fill="x", padx=20, pady=(8, 2))
        tk.Label(folder_row, text="WATCHING:", fg=DIM, bg=BG, font=MONO_SMALL).pack(side="left")
        self.folders_var = tk.StringVar(value=" | ".join(self.folders))
        tk.Label(folder_row, textvariable=self.folders_var, fg=NEON_CYAN, bg=BG, font=MONO_SMALL).pack(
            side="left", padx=6)
        NeonButton(folder_row, text="[ + ADD FOLDER ]", command=self.add_folder, fg=NEON_MAGENTA,
                   small=True).pack(side="right")

        self.out = OutputBoxContainer(self, height=12)

        q_frame = tk.LabelFrame(self, text=" QUARANTINE ", bg=BG, fg=NEON_MAGENTA, font=MONO_SMALL,
                                 bd=1, labelanchor="nw")
        q_frame.pack(fill="x", padx=20, pady=(0, 16))
        self.q_list = tk.Listbox(q_frame, bg=PANEL, fg=NEON_CYAN, font=MONO_SMALL, height=4,
                                  relief="flat", highlightthickness=0)
        self.q_list.pack(side="left", fill="x", expand=True, padx=8, pady=6)
        q_btns = tk.Frame(q_frame, bg=BG)
        q_btns.pack(side="left", padx=8)
        NeonButton(q_btns, text="[ RESTORE ]", command=self.restore_selected, fg=NEON_GREEN,
                   small=True).pack(fill="x", pady=2)
        NeonButton(q_btns, text="[ DELETE ]", command=self.delete_selected, fg=NEON_RED,
                   small=True).pack(fill="x", pady=2)

        self._refresh_quarantine()

    def _default_downloads(self):
        home = os.path.expanduser("~")
        d = os.path.join(home, "Downloads")
        return d if os.path.isdir(d) else home

    def add_folder(self):
        path = filedialog.askdirectory()
        if path and path not in self.folders:
            self.folders.append(path)
            self.folders_var.set(" | ".join(self.folders))

    def start_watch(self):
        self.watcher.start(self.folders)

    def stop_watch(self):
        self.watcher.stop()

    def log(self, text, tag=None):
        self.app.after(0, self.out.box.write, f"[{time.strftime('%H:%M:%S')}] {text}\n", tag)

    def on_scanned(self, path):
        self.stats["scanned"] += 1

    def on_threat(self, result):
        self.stats["threats"] += 1
        flags_text = "; ".join(result["flags"][:3])
        acted = "QUARANTINED" if result.get("quarantined_to") else "FLAGGED"
        self.log(f"[{result['level']}] {result['name']} — {acted} — {flags_text}", "alert")
        self.app.after(0, self._refresh_quarantine)
        title = f"{result['level']} THREAT: {result['name']}"
        body = f"{flags_text}\n→ {acted.lower()}" if flags_text else acted.lower()
        self.app.after(0, lambda: twg.Toast(self.app, title, body, level=result["level"]))

    def _refresh_quarantine(self):
        self.q_list.delete(0, "end")
        for entry in twe.list_quarantine():
            self.q_list.insert("end", f"[{entry['score']}] {entry['quarantined_name']}")

    def _selected_name(self):
        sel = self.q_list.curselection()
        if not sel:
            return None
        text = self.q_list.get(sel[0])
        return text.split("] ", 1)[1] if "] " in text else text

    def restore_selected(self):
        name = self._selected_name()
        if not name:
            return
        ok, info = twe.restore_file(name)
        self.log(f"restored: {name}" if ok else f"restore failed: {info}", "value" if ok else "err")
        self._refresh_quarantine()

    def delete_selected(self):
        name = self._selected_name()
        if not name:
            return
        if not messagebox.askyesno("Confirm", f"Permanently delete {name}?"):
            return
        ok, err = twe.delete_permanently(name)
        self.log(f"deleted: {name}" if ok else f"delete failed: {err}", "alert" if ok else "err")
        self._refresh_quarantine()


# ================================================================== SETTINGS

class SettingsPanel(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=BG)
        self.app = app
        section_title(self, "SETTINGS")

        tk.Label(self, text=("Optional free API keys unlock threat-intel lookups in IP RECON and "
                              "THREAT WATCH. Leave blank to skip those features."),
                 fg=DIM, bg=BG, font=MONO_SMALL, justify="left", wraplength=640).pack(
            anchor="w", padx=20, pady=(0, 14))

        self.entries = {}
        for key, label, url in [
            ("abuseipdb", "AbuseIPDB API key", "abuseipdb.com/account/api"),
            ("virustotal", "VirusTotal API key", "virustotal.com/gui/my-apikey"),
            ("shodan", "Shodan API key", "account.shodan.io/register"),
        ]:
            row = tk.Frame(self, bg=BG)
            row.pack(fill="x", padx=20, pady=4)
            tk.Label(row, text=f"{label}:", fg=NEON_CYAN, bg=BG, font=MONO_SMALL, width=22,
                     anchor="w").pack(side="left")
            var = tk.StringVar()
            tk.Entry(row, textvariable=var, bg=PANEL, fg=NEON_GREEN, insertbackground=NEON_GREEN,
                     font=MONO_SMALL, relief="flat", highlightthickness=1,
                     highlightbackground=NEON_GREEN, show="•").pack(side="left", fill="x", expand=True, ipady=3)
            tk.Label(row, text=f"get one: {url}", fg=DIM, bg=BG, font=("Consolas", 8)).pack(
                side="left", padx=8)
            self.entries[key] = var

        NeonButton(self, text="[ SAVE KEYS ]", command=self.save_keys, fg=NEON_MAGENTA).pack(
            anchor="w", padx=20, pady=(10, 20))

        tk.Frame(self, bg=NEON_GREEN, height=1).pack(fill="x", padx=20, pady=10)

        info = tk.Frame(self, bg=BG)
        info.pack(fill="x", padx=20, pady=4)
        tk.Label(info, text=f"Quarantine folder: {twe.QUARANTINE_DIR}", fg=DIM, bg=BG,
                 font=MONO_SMALL, anchor="w").pack(anchor="w")
        tk.Label(info, text="NET::RUNNER — heuristic security toolkit. Not a replacement for "
                             "real antivirus software. Only scans systems/networks you own or "
                             "have permission to test.",
                 fg=DIM, bg=BG, font=("Consolas", 9, "italic"), wraplength=640, justify="left").pack(
            anchor="w", pady=(10, 0))

        self.status = tk.Label(self, text="", fg=NEON_YELLOW, bg=BG, font=MONO_SMALL)
        self.status.pack(anchor="w", padx=20, pady=(10, 0))

        self._load_keys()

    def _load_keys(self):
        cfg = ip_info.load_config()
        for key, var in self.entries.items():
            var.set(cfg.get(key, ""))

    def save_keys(self):
        data = {k: v.get().strip() for k, v in self.entries.items()}
        try:
            with open(ip_info.CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            self.status.configure(text="SAVED.")
        except OSError as e:
            self.status.configure(text=f"SAVE FAILED: {e}")


# ================================================================== APP SHELL

class Dashboard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("NET::RUNNER — COMMAND CENTER")
        self.configure(bg=BG)
        self.geometry("1180x800")
        self.minsize(980, 680)

        sidebar = tk.Frame(self, bg=SIDEBAR, width=210)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        tk.Label(sidebar, text="NET::RUNNER", fg=NEON_GREEN, bg=SIDEBAR,
                 font=("Consolas", 16, "bold")).pack(anchor="w", padx=16, pady=(18, 2))
        tk.Label(sidebar, text="command center", fg=NEON_MAGENTA, bg=SIDEBAR,
                 font=MONO_SMALL).pack(anchor="w", padx=16, pady=(0, 16))
        tk.Frame(sidebar, bg=NEON_GREEN, height=1).pack(fill="x", padx=16, pady=(0, 10))

        self.nav_buttons = {}
        for name in NAV_ITEMS:
            btn = NeonButton(sidebar, text=name, command=lambda n=name: self.show(n),
                              fg=NEON_CYAN, wide=True)
            btn.pack(fill="x", padx=12, pady=3)
            self.nav_buttons[name] = btn

        content = tk.Frame(self, bg=BG)
        content.pack(side="left", fill="both", expand=True)

        self.panels = {
            "HOME": HomePanel(content, self),
            "IP RECON": IPReconPanel(content, self),
            "LOCAL NETWORK": LocalNetworkPanel(content, self),
            "PERSISTENCE AUDIT": PersistencePanel(content, self),
            "THREAT WATCH": ThreatWatchPanel(content, self),
            "SETTINGS": SettingsPanel(content, self),
        }
        for p in self.panels.values():
            p.place(x=0, y=0, relwidth=1, relheight=1)

        self.show("HOME")

    def show(self, name):
        self.panels[name].tkraise()
        for n, btn in self.nav_buttons.items():
            btn.configure(fg=NEON_GREEN if n == name else NEON_CYAN,
                          highlightbackground=NEON_GREEN if n == name else NEON_CYAN)


def main():
    app = Dashboard()
    app.mainloop()


if __name__ == "__main__":
    main()
