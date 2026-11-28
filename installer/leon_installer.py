"""leon.music installer: one dark window with the red ribbons, not a standard setup wizard.

Built by installer/build.py into dist/leon.music-setup.exe. It carries leon.music.exe and frontend.html,
installs them per user (no admin rights needed), adds shortcuts and an uninstall entry, and copies
itself into the install folder as uninstall.exe (run with --uninstall).
"""
import ctypes, math, os, shutil, subprocess, sys, threading, time, tkinter as tk, winreg
from pathlib import Path
from tkinter import filedialog

try:
    from _build_info import VERSION
except Exception:
    VERSION = "dev"

APP = "leon.music"
RES = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))          # bundled files
DEFAULT_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Programs" / APP
UNINST_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\leon.music"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
START_MENU = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
DATA_DIR = Path.home() / ".leon-music"
NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)

BG, BG2, BG3, FG, FG2, FG3, LINE = "#0b0b0d", "#141417", "#1f1f25", "#f4f4f6", "#a2a2ad", "#6b6b75", "#26262c"
ACC, ACC2 = "#e5282a", "#ff4a4c"
RIBBONS = [("#e5282a", 1.6, 0.0, -0.05, 0.26, 1.1, 0.22), ("#ff2d55", 1.15, 2.1, 0.16, 0.20, -0.8, 0.17),
           ("#ff6a3d", 2.1, 4.2, -0.24, 0.15, 1.5, 0.28)]

# ── Windows helpers ──────────────────────────────────────────────────────────────────────────────
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

def _ps(cmd: str):
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], creationflags=NOWIN,
                   capture_output=True, timeout=60)

def make_shortcut(lnk: Path, target: Path, workdir: Path):
    lnk.parent.mkdir(parents=True, exist_ok=True)
    q = lambda p: str(p).replace("'", "''")
    _ps(f"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{q(lnk)}');$s.TargetPath='{q(target)}';"
        f"$s.WorkingDirectory='{q(workdir)}';$s.IconLocation='{q(target)},0';$s.Description='leon.music';$s.Save()")

def running() -> bool:
    out = subprocess.run(["tasklist", "/fi", "imagename eq leon.music.exe", "/nh"], capture_output=True, text=True,
                         creationflags=NOWIN).stdout
    return "leon.music.exe" in out

def stop_running():
    subprocess.run(["taskkill", "/f", "/im", "leon.music.exe"], capture_output=True, creationflags=NOWIN)
    for _ in range(20):
        if not running():
            return
        time.sleep(0.25)

def reg_set(path, name, value, kind=winreg.REG_SZ):
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as k:
        winreg.SetValueEx(k, name, 0, kind, value)

def reg_del_value(path, name):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
    except OSError:
        pass

def installed_dir():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINST_KEY) as k:
            return Path(winreg.QueryValueEx(k, "InstallLocation")[0])
    except OSError:
        return None

# ── The window ───────────────────────────────────────────────────────────────────────────────────
class Installer(tk.Tk):
    def __init__(self, uninstall=False, test=False):
        super().__init__()
        self.uninstall, self.test = uninstall, test
        self.s = self.winfo_fpixels("1i") / 96                        # DPI scale
        W, H = self.px(880), self.px(540)
        self.W, self.H = W, H
        self.overrideredirect(True)
        self.configure(bg=BG)
        x, y = (self.winfo_screenwidth() - W) // 2, (self.winfo_screenheight() - H) // 2
        self.geometry(f"{W}x{H}+{x}+{y}")
        self.title("leon.music setup" if not uninstall else "Uninstall leon.music")
        try:
            self.iconbitmap(str(RES / "icon.ico"))
        except Exception:
            pass
        self.after(10, self._win_style)
        self.c = tk.Canvas(self, width=W, height=H, bg=BG, highlightthickness=0, bd=0)
        self.c.pack(fill="both", expand=True)
        self.split = int(W * 0.44)
        self.t0 = time.time()
        self.k = 0.0; self.kt = 0.0                                    # ribbon "gather" amount
        self.opts = {"desktop": True, "startup": True, "launch": True, "purge": False}
        self.dir = installed_dir() or DEFAULT_DIR
        self.page = None
        self.items = []
        self._drag = None
        self.c.bind("<ButtonPress-1>", self._drag_start)
        self.c.bind("<B1-Motion>", self._drag_move)
        self.bind("<Escape>", lambda e: self.close())
        self.show("uninstall" if uninstall else "welcome")
        self._tick()

    def px(self, v):
        return int(round(v * self.s))

    def font(self, size, weight="normal", fam="Segoe UI"):
        return (fam, -self.px(size), weight)

    # rounded corners + a taskbar button for a borderless window
    def _win_style(self):
        try:
            hwnd = ctypes.windll.user32.GetParent(self.winfo_id())
            GWL_EXSTYLE, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW = -20, 0x40000, 0x80
            st = ctypes.windll.user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            ctypes.windll.user32.SetWindowLongW(hwnd, GWL_EXSTYLE, (st & ~WS_EX_TOOLWINDOW) | WS_EX_APPWINDOW)
            pref = ctypes.c_int(2)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 33, ctypes.byref(pref), ctypes.sizeof(pref))
            self.withdraw(); self.after(10, self.deiconify)
        except Exception:
            pass

    def _drag_start(self, e):
        if e.y < self.px(46):
            self._drag = (e.x_root - self.winfo_x(), e.y_root - self.winfo_y())
        else:
            self._drag = None

    def _drag_move(self, e):
        if self._drag:
            self.geometry(f"+{e.x_root - self._drag[0]}+{e.y_root - self._drag[1]}")

    def close(self):
        if self.page in ("progress",):
            return
        self.destroy()

    # ── ribbons (same idea as the setup wizard in the app) ──
    def _tick(self):
        c, W, H = self.c, self.split, self.H
        c.delete("rib")
        t = time.time() - self.t0
        self.k += (self.kt - self.k) * 0.06
        K = self.k
        F, cx, cy = min(W, H) * 1.15, W * 0.5, H * 0.46
        rx = (0.35 + math.sin(t * 0.13) * 0.12) * (1 - K * 0.7); ry = math.sin(t * 0.09) * 0.35 * (1 - K)
        cX, sX, cY, sY = math.cos(rx), math.sin(rx), math.cos(ry), math.sin(ry)
        for col, f, ph0, ry0, amp, tw, sp in RIBBONS:
            for l in range(9):
                v = l / 8 - 0.5
                pts = []
                for k in range(46):
                    u = k / 45 - 0.5
                    ph = u * math.pi * 2 * f + t * sp * 2 + ph0
                    twist = math.sin(u * math.pi * 1.3 + t * 0.25 + ph0) * tw + u * 1.2
                    w = 0.34 * (1 - K * 0.82)
                    x = u * 3.4
                    y = ry0 * (1 - K) + math.sin(ph) * amp * 1.5 * (1 - K * 0.75) + v * w * math.cos(twist)
                    z = math.cos(ph * 0.8) * 0.45 * (1 - K * 0.6) + v * w * math.sin(twist)
                    y2, z2 = y * cX - z * sX, y * sX + z * cX
                    x3, z3 = x * cY + z2 * sY, -x * sY + z2 * cY
                    d = F / (2.3 + z3) * 0.95
                    pts += [cx + x3 * d, cy + y2 * d]
                edge = max(0.05, 1 - abs(v) * 1.7)
                c.create_line(*pts, fill=self._fade(col, 0.25 + 0.6 * edge * (1 + K * 0.5)), width=max(1, self.px(1.2)),
                              smooth=True, tags="rib")
        c.tag_lower("rib"); c.tag_lower("ribbg")
        self.after(33, self._tick)

    def _fade(self, hexcol, a):
        a = max(0.0, min(1.0, a))
        r, g, b = int(hexcol[1:3], 16), int(hexcol[3:5], 16), int(hexcol[5:7], 16)
        br, bg_, bb = 0x10, 0x06, 0x08
        return f"#{int(br + (r - br) * a):02x}{int(bg_ + (g - bg_) * a):02x}{int(bb + (b - bb) * a):02x}"

    # ── drawing helpers ──
    def rrect(self, x1, y1, x2, y2, r, **kw):
        p = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
        return self.c.create_polygon(p, smooth=True, **kw)

    def button(self, x, y, w, h, text, cmd, primary=True, tag="ui"):
        fill, hov, fg = (ACC, ACC2, "#ffffff") if primary else (BG3, "#2a2a31", FG)
        b = self.rrect(x, y, x + w, y + h, self.px(14), fill=fill, outline="", tags=(tag,))
        t = self.c.create_text(x + w / 2, y + h / 2, text=text, fill=fg, font=self.font(14, "bold"), tags=(tag,))
        for it in (b, t):
            self.c.tag_bind(it, "<Enter>", lambda e: (self.c.itemconfig(b, fill=hov), self.c.config(cursor="hand2")))
            self.c.tag_bind(it, "<Leave>", lambda e: (self.c.itemconfig(b, fill=fill), self.c.config(cursor="")))
            self.c.tag_bind(it, "<ButtonRelease-1>", lambda e: cmd())
        return b, t

    def toggle(self, x, y, key, label, sub=""):
        c = self.c
        box = self.rrect(x, y, x + self.px(22), y + self.px(22), self.px(6), fill="", outline=LINE, width=2, tags="ui")
        tick = c.create_text(x + self.px(11), y + self.px(11), text="✓", fill="#fff", font=self.font(13, "bold"), tags="ui")
        lab = c.create_text(x + self.px(34), y + self.px(2), text=label, anchor="nw", fill=FG, font=self.font(13.5, "bold"), tags="ui")
        sl = c.create_text(x + self.px(34), y + self.px(21), text=sub, anchor="nw", fill=FG3, font=self.font(11.5), tags="ui") if sub else None
        def paint():
            on = self.opts[key]
            c.itemconfig(box, fill=ACC if on else "", outline=ACC if on else LINE)
            c.itemconfig(tick, state="normal" if on else "hidden")
        def flip(e=None):
            self.opts[key] = not self.opts[key]; paint()
        for it in [box, tick, lab] + ([sl] if sl else []):
            c.tag_bind(it, "<ButtonRelease-1>", flip)
            c.tag_bind(it, "<Enter>", lambda e: c.config(cursor="hand2")); c.tag_bind(it, "<Leave>", lambda e: c.config(cursor=""))
        paint()

    def chrome(self):
        c, W, H, S = self.c, self.W, self.H, self.split
        c.delete("all")
        c.create_rectangle(0, 0, S, H, fill="#100608", outline="", tags="ribbg")
        c.create_rectangle(S, 0, W, H, fill=BG, outline="")
        # brand
        c.create_oval(self.px(34), H - self.px(70), self.px(48), H - self.px(56), fill=ACC, outline="")
        c.create_text(self.px(58), H - self.px(64), text=APP, anchor="w", fill="#fff", font=self.font(30, "bold", "Segoe UI Black"))
        c.create_text(self.px(36), H - self.px(30), text=f"Version {VERSION}", anchor="w", fill="#8d8d98", font=self.font(11.5))
        # close
        cx = W - self.px(26)
        x = c.create_text(cx, self.px(24), text="✕", fill=FG3, font=self.font(15), tags="close")
        c.tag_bind(x, "<ButtonRelease-1>", lambda e: self.close())
        c.tag_bind(x, "<Enter>", lambda e: c.itemconfig(x, fill=FG)); c.tag_bind(x, "<Leave>", lambda e: c.itemconfig(x, fill=FG3))

    def heading(self, eyebrow, title, sub, y):
        c, L = self.c, self.split + self.px(48)
        wrap = self.W - L - self.px(48)
        c.create_text(L, y, text=eyebrow.upper(), anchor="nw", fill=ACC, font=self.font(10.5, "bold"))
        t = c.create_text(L, y + self.px(22), text=title, anchor="nw", fill=FG, width=wrap, font=self.font(32, "bold", "Segoe UI Black"))
        y2 = c.bbox(t)[3] + self.px(10)
        s = c.create_text(L, y2, text=sub, anchor="nw", fill=FG2, width=wrap, font=self.font(13))
        return c.bbox(s)[3] + self.px(22)

    # ── pages ──
    def show(self, page):
        self.page = page
        self.chrome()
        getattr(self, "p_" + page)()

    def p_welcome(self):
        c, L, W = self.c, self.split + self.px(48), self.W
        upd = installed_dir() is not None
        y = self.heading("Update" if upd else "Install", "Your music, your server." if not upd else "Update leon.music",
                         "leon.music turns the music on your computer into your own streaming service. It runs quietly in the "
                         "tray, and everyone you invite listens in their browser." if not upd else
                         "A new version will replace the old one. Your library, accounts and playlists stay exactly as they are.",
                         self.px(70))
        c.create_text(L, y, text="INSTALL TO", anchor="nw", fill=FG3, font=self.font(10, "bold"))
        y += self.px(20)
        self.rrect(L, y, W - self.px(48), y + self.px(42), self.px(10), fill=BG2, outline=LINE, tags="ui")
        self.dir_txt = c.create_text(L + self.px(14), y + self.px(21), text=self._short(self.dir), anchor="w", fill=FG, font=self.font(12))
        ch = c.create_text(W - self.px(62), y + self.px(21), text="Change", anchor="e", fill=ACC, font=self.font(12, "bold"))
        c.tag_bind(ch, "<ButtonRelease-1>", lambda e: self._pick_dir())
        c.tag_bind(ch, "<Enter>", lambda e: c.config(cursor="hand2")); c.tag_bind(ch, "<Leave>", lambda e: c.config(cursor=""))
        y += self.px(62)
        self.toggle(L, y, "desktop", "Desktop shortcut"); y += self.px(38)
        self.toggle(L, y, "startup", "Start when Windows starts", "Keeps your server online for everyone you invite"); y += self.px(50)
        self.toggle(L, y, "launch", "Open leon.music when it's installed")
        self.button(L, self.H - self.px(90), W - L - self.px(48), self.px(52), "Update" if upd else "Install", self.install)

    def _short(self, p, n=46):
        s = str(p)
        return s if len(s) <= n else "…" + s[-(n - 1):]

    def _pick_dir(self):
        d = filedialog.askdirectory(initialdir=str(self.dir.parent if self.dir.parent.exists() else Path.home()),
                                    title="Where should leon.music go?")
        if d:
            p = Path(d)
            self.dir = p if p.name.lower() == APP else p / APP
            self.c.itemconfig(self.dir_txt, text=self._short(self.dir))

    def p_progress(self):
        c, L, W = self.c, self.split + self.px(48), self.W
        y = self.heading("Installing" if not self.uninstall else "Removing", "Hang tight…" if not self.uninstall else "Removing leon.music…",
                         "This only takes a few seconds.", self.px(150))
        bw = W - L - self.px(48)
        self.rrect(L, y, L + bw, y + self.px(8), self.px(4), fill=BG3, outline="")
        self.bar = (L, y, bw)
        self.fill = self.rrect(L, y, L + self.px(8), y + self.px(8), self.px(4), fill=ACC, outline="")
        self.status = c.create_text(L, y + self.px(24), text="", anchor="nw", fill=FG3, font=self.font(11.5))

    def set_progress(self, f, msg):
        def ui():
            L, y, bw = self.bar
            self.c.delete(self.fill)
            self.fill = self.rrect(L, y, L + max(self.px(8), bw * f), y + self.px(8), self.px(4), fill=ACC, outline="")
            self.c.itemconfig(self.status, text=msg)
        self.after(0, ui)

    def p_done(self):
        L, W = self.split + self.px(48), self.W
        self.heading("All done", "You're all set.",
                     "leon.music lives in your system tray (bottom right, next to the clock). Open it from there or from the "
                     "Start menu any time. The first time, it walks you through pointing it at your music.", self.px(140))
        self.button(L, self.H - self.px(90), W - L - self.px(48), self.px(52), "Open leon.music", self._launch_and_close)
        self.kt = 1.0

    def p_error(self):
        L, W = self.split + self.px(48), self.W
        self.heading("Something went wrong", "That didn't work.", self.err, self.px(140))
        self.button(L, self.H - self.px(90), W - L - self.px(48), self.px(52), "Close", self.destroy, primary=False)

    def p_uninstall(self):
        L, W = self.split + self.px(48), self.W
        y = self.heading("Uninstall", "Remove leon.music?",
                         "The app, its shortcuts and its start-up entry are removed. Your music files are never touched.", self.px(90))
        self.toggle(L, y, "purge", "Also delete my leon.music data",
                    "Accounts, playlists, likes, play history and settings (.leon-music)")
        bw = (W - L - self.px(48) - self.px(12)) // 2
        self.button(L, self.H - self.px(90), bw, self.px(52), "Keep it", self.destroy, primary=False)
        self.button(L + bw + self.px(12), self.H - self.px(90), bw, self.px(52), "Uninstall", self.remove)

    def p_removed(self):
        L, W = self.split + self.px(48), self.W
        self.heading("Uninstalled", "leon.music is gone.",
                     "Thanks for listening. Your music folder is exactly where you left it." +
                     ("" if self.opts["purge"] else " Your library data is still in .leon-music if you ever come back."), self.px(140))
        self.button(L, self.H - self.px(90), W - L - self.px(48), self.px(52), "Close", self._finish_uninstall, primary=False)
        self.kt = 1.0

    # ── work ──
    def install(self):
        self.show("progress")
        threading.Thread(target=self._install, daemon=True).start()

    def _install(self):
        try:
            d = self.dir
            if not self.test and running():
                self.set_progress(0.1, "Closing the running leon.music…"); stop_running()
            self.set_progress(0.2, "Copying leon.music…")
            d.mkdir(parents=True, exist_ok=True)
            for f in ("leon.music.exe", "frontend.html", "icon.ico"):
                shutil.copy2(RES / f, d / f)
            if getattr(sys, "frozen", False):
                shutil.copy2(sys.executable, d / "uninstall.exe")
            self.set_progress(0.55, "Adding shortcuts…")
            exe = d / "leon.music.exe"
            if not self.test:
                make_shortcut(START_MENU / "leon.music.lnk", exe, d)
                desk = Path(os.environ.get("USERPROFILE", Path.home())) / "Desktop" / "leon.music.lnk"
                if self.opts["desktop"]:
                    make_shortcut(desk, exe, d)
                elif desk.exists():
                    desk.unlink()
                self.set_progress(0.75, "Registering with Windows…")
                if self.opts["startup"]:
                    reg_set(RUN_KEY, APP, f'"{exe}"')
                else:
                    reg_del_value(RUN_KEY, APP)
                size = sum(f.stat().st_size for f in d.iterdir() if f.is_file()) // 1024
                for name, val in (("DisplayName", "leon.music"), ("DisplayVersion", VERSION), ("Publisher", "leon.music"),
                                  ("DisplayIcon", str(d / "icon.ico")), ("InstallLocation", str(d)),
                                  ("UninstallString", f'"{d / "uninstall.exe"}" --uninstall'),
                                  ("URLInfoAbout", "https://weareleon.github.io/leonmusic/")):
                    reg_set(UNINST_KEY, name, val)
                for name in ("NoModify", "NoRepair"):
                    reg_set(UNINST_KEY, name, 1, winreg.REG_DWORD)
                reg_set(UNINST_KEY, "EstimatedSize", size, winreg.REG_DWORD)
            self.set_progress(1.0, "Done")
            time.sleep(0.5)
            self.after(0, lambda: self.show("done"))
        except Exception as e:
            self.err = f"{type(e).__name__}: {e}"
            self.after(0, lambda: self.show("error"))

    def _launch_and_close(self):
        if self.opts["launch"] and not self.test:
            subprocess.Popen([str(self.dir / "leon.music.exe")], cwd=str(self.dir), creationflags=NOWIN)
        self.destroy()

    def remove(self):
        self.show("progress")
        threading.Thread(target=self._remove, daemon=True).start()

    def _remove(self):
        try:
            d = installed_dir() or Path(sys.executable).parent
            self.dir = d
            if not self.test:
                self.set_progress(0.15, "Closing leon.music…"); stop_running()
                self.set_progress(0.4, "Removing shortcuts…")
                for lnk in (START_MENU / "leon.music.lnk", Path(os.environ.get("USERPROFILE", Path.home())) / "Desktop" / "leon.music.lnk"):
                    try:
                        lnk.unlink()
                    except OSError:
                        pass
                reg_del_value(RUN_KEY, APP)
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINST_KEY)
                except OSError:
                    pass
            self.set_progress(0.7, "Removing files…")
            me = Path(sys.executable).resolve() if getattr(sys, "frozen", False) else None
            for f in list(d.iterdir()) if d.exists() else []:
                if me and f.resolve() == me:
                    continue                                    # can't delete ourselves while running; done on exit
                shutil.rmtree(f, ignore_errors=True) if f.is_dir() else f.unlink(missing_ok=True)
            if self.opts["purge"] and not self.test:
                self.set_progress(0.85, "Deleting your leon.music data…")
                shutil.rmtree(DATA_DIR, ignore_errors=True)
            self.set_progress(1.0, "Done")
            time.sleep(0.4)
            self.after(0, lambda: self.show("removed"))
        except Exception as e:
            self.err = f"{type(e).__name__}: {e}"
            self.after(0, lambda: self.show("error"))

    def _finish_uninstall(self):
        if getattr(sys, "frozen", False) and not self.test:          # delete uninstall.exe and the folder once we've exited
            d = self.dir
            subprocess.Popen(f'cmd /c ping -n 3 127.0.0.1 >nul & rmdir /s /q "{d}"', creationflags=NOWIN, shell=True)
        self.destroy()


def silent(args):
    """Scripted install/uninstall without the window:
       leon.music-setup.exe --silent [--dir PATH] [--no-desktop] [--no-startup] [--no-launch]
       uninstall.exe --uninstall --silent [--purge]"""
    class Headless:                                       # reuse the real install/remove code without Tk
        set_progress = staticmethod(lambda f, m: print(f"{int(f * 100):3d}%  {m}"))
        after = staticmethod(lambda ms, fn: None)
        test = False
    h = Headless()
    h.uninstall = "--uninstall" in [a.lower() for a in args]
    h.opts = {"desktop": "--no-desktop" not in args, "startup": "--no-startup" not in args,
              "launch": "--no-launch" not in args, "purge": "--purge" in args}
    h.dir = Path(args[args.index("--dir") + 1]) if "--dir" in args else (installed_dir() or DEFAULT_DIR)
    h.show = lambda page: print("Error:", h.err) if page == "error" else None
    Headless.after = staticmethod(lambda ms, fn: fn())
    if h.uninstall:
        Installer._remove(h)
        if getattr(sys, "frozen", False):                  # remove uninstall.exe + the folder once we've exited
            subprocess.Popen(f'cmd /c ping -n 3 127.0.0.1 >nul & rmdir /s /q "{h.dir}"', creationflags=NOWIN, shell=True)
    else:
        Installer._install(h)
        if h.opts["launch"]:
            subprocess.Popen([str(h.dir / "leon.music.exe")], cwd=str(h.dir), creationflags=NOWIN)


if __name__ == "__main__":
    args = sys.argv[1:]
    low = [a.lower() for a in args]
    if "--silent" in low:
        silent(args)
    else:
        Installer(uninstall="--uninstall" in low, test="--test" in low).mainloop()
