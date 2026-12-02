#!/usr/bin/env python3
"""
NET::RUNNER — THREAT WATCH

Watches chosen folders (Downloads by default) for new files, runs them
through heuristic checks, and — for anything that looks dangerous — slides
a neon toast notification in from the bottom-right corner of the screen and
quarantines the file (moves it to a local, recoverable quarantine folder;
see the dashboard to restore or permanently delete).

This is a heuristic helper, not a replacement for real antivirus software.
Keep Windows Defender (or your AV of choice) enabled. See the module
docstring in threat_watcher_engine.py for details on what it checks.

Run:
    python threat_watcher_gui.py
Requires threat_watcher_engine.py in the same folder.
"""
import os
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox

import threat_watcher_engine as engine

# ---------------------------------------------------------------- palette

BG = "#05060a"
PANEL = "#0b0e16"
NEON_GREEN = "#39ff14"
NEON_CYAN = "#00e5ff"
NEON_MAGENTA = "#ff2bd6"
NEON_YELLOW = "#f6ff00"
NEON_RED = "#ff3b3b"
DIM = "#4a5568"

MONO = ("Consolas", 11)
MONO_BOLD = ("Consolas", 11, "bold")
MONO_SMALL = ("Consolas", 9)
TITLE_FONT = ("Consolas", 22, "bold")

POLL_SECONDS = 2
STABLE_POLLS_REQUIRED = 2   # file size must be unchanged for this many polls before analysis
TOAST_DISPLAY_MS = 6000
TOAST_WIDTH = 340
TOAST_HEIGHT = 110
TOAST_MARGIN = 16


# ---------------------------------------------------------------- watcher thread

class Watcher:
    """Polls watched folders for new, size-stable files and reports threats."""

    def __init__(self, on_threat, on_scanned, on_log):
        self.on_threat = on_threat      # callback(analysis_dict)
        self.on_scanned = on_scanned    # callback(path) - called for every file checked (clean or not)
        self.on_log = on_log            # callback(str)
        self.folders = []
        self.running = False
        self._thread = None
        self._seen = {}       # path -> (size, stable_count)
        self._processed = set()
        self.auto_quarantine_threshold = 6   # score >= this -> auto quarantine (HIGH)
        self.check_vt = False
        self.vt_key = engine.load_vt_key()

    def start(self, folders):
        self.folders = [f for f in folders if os.path.isdir(f)]
        if not self.folders:
            self.on_log("[!] No valid folders to watch.")
            return
        self.running = True
        self._seen.clear()
        self._processed.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        self.on_log(f"[>] WATCHING: {', '.join(self.folders)}")

    def stop(self):
        self.running = False
        self.on_log("[>] WATCH STOPPED.")

    def _loop(self):
        while self.running:
            try:
                self._poll_once()
            except Exception as e:  # keep the watcher alive no matter what
                self.on_log(f"[!] watcher error: {e}")
            time.sleep(POLL_SECONDS)

    def _poll_once(self):
        current_paths = set()
        for folder in self.folders:
            try:
                names = os.listdir(folder)
            except OSError:
                continue
            for name in names:
                path = os.path.join(folder, name)
                if not os.path.isfile(path) or name.lower().endswith(":zone.identifier"):
                    continue
                current_paths.add(path)
                if path in self._processed:
                    continue
                try:
                    size = os.path.getsize(path)
                except OSError:
                    continue
                prev = self._seen.get(path)
                if prev and prev[0] == size:
                    stable = prev[1] + 1
                else:
                    stable = 0
                self._seen[path] = (size, stable)
                if stable >= STABLE_POLLS_REQUIRED:
                    self._processed.add(path)
                    self._analyze(path)
        # forget files that disappeared (moved/deleted elsewhere) so memory doesn't grow forever
        gone = set(self._seen) - current_paths
        for g in gone:
            self._seen.pop(g, None)
            self._processed.discard(g)

    def _analyze(self, path):
        if not os.path.isfile(path):
            return
        result = engine.analyze_file(path, vt_api_key=self.vt_key, check_vt=self.check_vt)
        self.on_scanned(path)
        if result["level"] in ("MEDIUM", "HIGH"):
            quarantined_path, err = (None, None)
            if result["score"] >= self.auto_quarantine_threshold:
                quarantined_path, err = engine.quarantine_file(path, result["flags"], result["score"])
                result["quarantined_to"] = quarantined_path
                result["quarantine_error"] = err
            self.on_threat(result)
        else:
            self.on_log(f"[ok] {os.path.basename(path)} — clean")


# ---------------------------------------------------------------- toast popup

class Toast(tk.Toplevel):
    """A neon notification that slides in from the bottom-right corner."""

    _active = []  # class-level stack of live toasts, for positioning

    def __init__(self, root, title_text, body_text, level="HIGH", on_click=None):
        super().__init__(root)
        self.overrideredirect(True)
        self.attributes("-topmost", True)
        try:
            self.attributes("-alpha", 0.0)
        except tk.TclError:
            pass
        color = NEON_RED if level == "HIGH" else NEON_YELLOW

        outer = tk.Frame(self, bg=color, bd=0)
        outer.pack(fill="both", expand=True)
        inner = tk.Frame(outer, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=2, pady=2)

        header = tk.Frame(inner, bg=PANEL)
        header.pack(fill="x", padx=12, pady=(10, 2))
        tk.Label(header, text="⚠ THREAT WATCH", fg=color, bg=PANEL, font=MONO_BOLD).pack(side="left")
        close_btn = tk.Label(header, text="✕", fg=DIM, bg=PANEL, font=MONO_SMALL, cursor="hand2")
        close_btn.pack(side="right")
        close_btn.bind("<Button-1>", lambda e: self._dismiss())

        tk.Label(inner, text=title_text, fg=NEON_GREEN, bg=PANEL, font=MONO_BOLD,
                 anchor="w", justify="left", wraplength=TOAST_WIDTH - 24).pack(
            fill="x", padx=12, pady=(0, 2))
        tk.Label(inner, text=body_text, fg=DIM, bg=PANEL, font=MONO_SMALL,
                 anchor="w", justify="left", wraplength=TOAST_WIDTH - 24).pack(
            fill="x", padx=12, pady=(0, 10))

        inner.bind("<Button-1>", lambda e: on_click() if on_click else None)
        self.bind("<Button-1>", lambda e: on_click() if on_click else None)

        Toast._active.append(self)
        self._slide_in()
        self.after(TOAST_DISPLAY_MS, self._dismiss)

    def _target_xy(self):
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        index = Toast._active.index(self) if self in Toast._active else len(Toast._active)
        x = screen_w - TOAST_WIDTH - TOAST_MARGIN
        y = screen_h - TOAST_MARGIN - (TOAST_HEIGHT + 10) * (index + 1)
        return x, y

    def _slide_in(self, step=0, steps=12):
        screen_w = self.winfo_screenwidth()
        target_x, target_y = self._target_xy()
        start_x = screen_w + 10
        progress = step / steps
        eased = 1 - (1 - progress) ** 3  # ease-out cubic
        x = int(start_x + (target_x - start_x) * eased)
        self.geometry(f"{TOAST_WIDTH}x{TOAST_HEIGHT}+{x}+{target_y}")
        try:
            self.attributes("-alpha", min(1.0, eased + 0.15))
        except tk.TclError:
            pass
        if step < steps:
            self.after(15, lambda: self._slide_in(step + 1, steps))
        else:
            self.geometry(f"{TOAST_WIDTH}x{TOAST_HEIGHT}+{target_x}+{target_y}")

    def _dismiss(self, step=0, steps=10):
        if not self.winfo_exists():
            return
        try:
            alpha = max(0.0, 1.0 - step / steps)
            self.attributes("-alpha", alpha)
        except tk.TclError:
            pass
        if step < steps:
            self.after(15, lambda: self._dismiss(step + 1, steps))
        else:
            if self in Toast._active:
                Toast._active.remove(self)
            self.destroy()
            self._reflow()

    def _reflow(self):
        """Slide remaining toasts down to fill the gap."""
        for t in list(Toast._active):
            if t.winfo_exists():
                x, y = t._target_xy()
                t.geometry(f"{TOAST_WIDTH}x{TOAST_HEIGHT}+{x}+{y}")


# ---------------------------------------------------------------- main app

class ThreatWatchApp:
    def __init__(self, root):
        self.root = root
        root.title("NET::RUNNER — THREAT WATCH")
        root.configure(bg=BG)
        root.geometry("900x680")
        root.minsize(760, 540)

        self.watcher = Watcher(self.on_threat, self.on_scanned, self.log)
        self.folders = [self._default_downloads()]
        self.stats = {"scanned": 0, "threats": 0}

        self._build_header()
        self._build_controls()
        self._build_folders_row()
        self._build_log()
        self._build_quarantine_panel()
        self._build_status_bar()

        self.log("SYSTEM READY. ADD FOLDERS IF YOU WANT, THEN HIT START WATCH.", "dim")
        self._refresh_quarantine_list()

    def _default_downloads(self):
        home = os.path.expanduser("~")
        downloads = os.path.join(home, "Downloads")
        return downloads if os.path.isdir(downloads) else home

    # ------------------------------------------------------------ layout

    def _build_header(self):
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill="x", padx=20, pady=(16, 6))
        tk.Label(bar, text="NET::RUNNER", fg=NEON_GREEN, bg=BG, font=TITLE_FONT).pack(side="left")
        tk.Label(bar, text=" // THREAT WATCH", fg=NEON_MAGENTA, bg=BG,
                 font=("Consolas", 12, "bold")).pack(side="left", padx=(4, 0))
        tk.Frame(self.root, bg=NEON_GREEN, height=2).pack(fill="x", padx=20, pady=(0, 10))

    def _build_controls(self):
        row = tk.Frame(self.root, bg=BG)
        row.pack(fill="x", padx=20)

        self.start_btn = NeonButton(row, text="[ START WATCH ]", command=self.start_watch, fg=NEON_GREEN)
        self.start_btn.pack(side="left")
        self.stop_btn = NeonButton(row, text="[ STOP WATCH ]", command=self.stop_watch, fg=NEON_RED)
        self.stop_btn.pack(side="left", padx=(6, 0))

        tk.Label(row, text="SENSITIVITY:", fg=DIM, bg=BG, font=MONO_SMALL).pack(side="left", padx=(20, 4))
        self.sensitivity_var = tk.StringVar(value="MEDIUM")
        for label, threshold in [("LOW", 8), ("MEDIUM", 6), ("HIGH", 4)]:
            rb = tk.Radiobutton(row, text=label, value=label, variable=self.sensitivity_var,
                                 bg=BG, fg=NEON_CYAN, selectcolor=PANEL, activebackground=BG,
                                 activeforeground=NEON_CYAN, font=MONO_SMALL,
                                 command=lambda t=threshold: self._set_threshold(t))
            rb.pack(side="left")

        self.vt_var = tk.BooleanVar(value=False)
        has_key = bool(self.watcher.vt_key)
        vt_cb = tk.Checkbutton(row, text="VIRUSTOTAL HASH CHECK" + ("" if has_key else " (no key configured)"),
                                variable=self.vt_var, bg=BG, fg=NEON_CYAN if has_key else DIM,
                                selectcolor=PANEL, activebackground=BG, font=MONO_SMALL,
                                state="normal" if has_key else "disabled",
                                command=lambda: setattr(self.watcher, "check_vt", self.vt_var.get()))
        vt_cb.pack(side="left", padx=(20, 0))

    def _set_threshold(self, t):
        self.watcher.auto_quarantine_threshold = t

    def _build_folders_row(self):
        row = tk.Frame(self.root, bg=BG)
        row.pack(fill="x", padx=20, pady=(10, 2))
        tk.Label(row, text="WATCHING:", fg=DIM, bg=BG, font=MONO_SMALL).pack(side="left")
        self.folders_var = tk.StringVar(value=" | ".join(self.folders))
        tk.Label(row, textvariable=self.folders_var, fg=NEON_CYAN, bg=BG, font=MONO_SMALL).pack(
            side="left", padx=(6, 0))
        NeonButton(row, text="[ + ADD FOLDER ]", command=self.add_folder, fg=NEON_MAGENTA,
                   small=True).pack(side="right")

    def add_folder(self):
        path = filedialog.askdirectory()
        if path and path not in self.folders:
            self.folders.append(path)
            self.folders_var.set(" | ".join(self.folders))

    def _build_log(self):
        frame = tk.Frame(self.root, bg=NEON_GREEN)
        frame.pack(fill="both", expand=True, padx=20, pady=(10, 6))
        inner = tk.Frame(frame, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=1, pady=1)

        self.log_text = tk.Text(inner, bg=PANEL, fg=NEON_GREEN, insertbackground=NEON_GREEN,
                                 font=MONO, relief="flat", wrap="word", padx=12, pady=10, height=14)
        self.log_text.pack(fill="both", expand=True)
        self.log_text.configure(state="disabled")
        self.log_text.tag_config("dim", foreground=DIM)
        self.log_text.tag_config("warn", foreground=NEON_YELLOW)
        self.log_text.tag_config("alert", foreground=NEON_RED, font=MONO_BOLD)
        self.log_text.tag_config("ok", foreground=NEON_GREEN)

    def _build_quarantine_panel(self):
        frame = tk.LabelFrame(self.root, text=" QUARANTINE ", bg=BG, fg=NEON_MAGENTA,
                               font=MONO_SMALL, bd=1, labelanchor="nw")
        frame.pack(fill="x", padx=20, pady=(0, 10))

        self.quarantine_list = tk.Listbox(frame, bg=PANEL, fg=NEON_CYAN, font=MONO_SMALL,
                                           height=5, relief="flat", selectbackground="#1a1f2e",
                                           highlightthickness=0)
        self.quarantine_list.pack(fill="x", padx=8, pady=(6, 4), side="left", expand=True)

        btns = tk.Frame(frame, bg=BG)
        btns.pack(side="left", padx=8)
        NeonButton(btns, text="[ RESTORE ]", command=self.restore_selected, fg=NEON_GREEN,
                   small=True).pack(fill="x", pady=2)
        NeonButton(btns, text="[ DELETE PERMANENTLY ]", command=self.delete_selected, fg=NEON_RED,
                   small=True).pack(fill="x", pady=2)

    def _build_status_bar(self):
        self.status_var = tk.StringVar(value="IDLE — not watching")
        tk.Label(self.root, textvariable=self.status_var, fg=NEON_YELLOW, bg=BG,
                 font=MONO_SMALL, anchor="w").pack(fill="x", padx=22, pady=(0, 10))

    # ------------------------------------------------------------ watch control

    def start_watch(self):
        self.watcher.start(self.folders)
        self.status_var.set(f"WATCHING ({len(self.folders)} folder(s)) — "
                             f"scanned {self.stats['scanned']} | threats {self.stats['threats']}")

    def stop_watch(self):
        self.watcher.stop()
        self.status_var.set("IDLE — not watching")

    # ------------------------------------------------------------ callbacks (called from watcher thread)

    def log(self, text, tag=None):
        self.root.after(0, self._log_ui, text, tag)

    def _log_ui(self, text, tag):
        self.log_text.configure(state="normal")
        ts = time.strftime("%H:%M:%S")
        self.log_text.insert("end", f"[{ts}] {text}\n", tag)
        self.log_text.configure(state="disabled")
        self.log_text.see("end")

    def on_scanned(self, path):
        self.stats["scanned"] += 1
        self.log(f"scanned: {os.path.basename(path)}", "dim")
        self.root.after(0, self._update_status)

    def on_threat(self, result):
        self.stats["threats"] += 1
        self.root.after(0, self._update_status)
        flags_text = "; ".join(result["flags"][:3])
        acted = "QUARANTINED" if result.get("quarantined_to") else "FLAGGED (below auto-action threshold)"
        self.log(f"[{result['level']}] {result['name']} — {acted} — {flags_text}", "alert")
        self.root.after(0, self._refresh_quarantine_list)

        title = f"{result['level']} THREAT: {result['name']}"
        body = (f"{flags_text}\n→ {acted.lower()}" if flags_text else acted.lower())
        self.root.after(0, lambda: Toast(self.root, title, body, level=result["level"]))

    def _update_status(self):
        watching = " WATCHING" if self.watcher.running else "IDLE"
        self.status_var.set(f"{watching} — scanned {self.stats['scanned']} | threats {self.stats['threats']}")

    # ------------------------------------------------------------ quarantine panel

    def _refresh_quarantine_list(self):
        self.quarantine_list.delete(0, "end")
        for entry in engine.list_quarantine():
            self.quarantine_list.insert(
                "end", f"[{entry['score']}] {entry['quarantined_name']}"
            )

    def _selected_quarantine_name(self):
        sel = self.quarantine_list.curselection()
        if not sel:
            return None
        text = self.quarantine_list.get(sel[0])
        return text.split("] ", 1)[1] if "] " in text else text

    def restore_selected(self):
        name = self._selected_quarantine_name()
        if not name:
            return
        ok, info = engine.restore_file(name)
        if ok:
            self.log(f"restored: {name} -> {info}", "ok")
        else:
            messagebox.showerror("Restore failed", str(info))
        self._refresh_quarantine_list()

    def delete_selected(self):
        name = self._selected_quarantine_name()
        if not name:
            return
        if not messagebox.askyesno("Confirm", f"Permanently delete {name}? This cannot be undone."):
            return
        ok, err = engine.delete_permanently(name)
        if ok:
            self.log(f"permanently deleted: {name}", "alert")
        else:
            messagebox.showerror("Delete failed", str(err))
        self._refresh_quarantine_list()


class NeonButton(tk.Label):
    def __init__(self, parent, text, command, fg=NEON_GREEN, small=False):
        font = MONO_SMALL if small else MONO_BOLD
        super().__init__(parent, text=text, fg=fg, bg=BG, font=font, cursor="hand2",
                          padx=10, pady=5 if not small else 3,
                          highlightthickness=1, highlightbackground=fg)
        self.bind("<Button-1>", lambda e: command())
        self.bind("<Enter>", lambda e: self.configure(bg="#111827"))
        self.bind("<Leave>", lambda e: self.configure(bg=BG))


def main():
    root = tk.Tk()
    ThreatWatchApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
