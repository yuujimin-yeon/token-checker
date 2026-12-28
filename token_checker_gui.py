"""
Token Expiry Checker - shows when the certificates in a SafeNet eToken expire (minimal UI).
- Reads certificates over PKCS#11 (no PIN required, works offline)
- Check selected certificates, or all of them
- Light / dark theme

Install first:  pip install PyKCS11 cryptography
Also requires SafeNet Authentication Client (SAC) on this machine.
Run:            python token_checker_gui.py
"""
import platform
import tkinter as tk
import tkinter.font as tkfont
from tkinter import messagebox
from datetime import datetime, timezone

from PyKCS11 import PyKCS11Lib, CKA_CLASS, CKO_CERTIFICATE, CKA_VALUE, CKA_LABEL
from cryptography import x509

APP_TITLE = "Token Expiry Checker"
DEFAULT_WARN_DAYS = 30
PAD = 28  # main window padding, in pixels

# Default location of the SafeNet PKCS#11 library on each OS
LIB_PATHS = {
    "Windows": r"C:\Windows\System32\eTPKCS11.dll",
    "Linux": "/usr/lib/libeToken.so",
    "Darwin": "/usr/local/lib/libeTPkcs11.dylib",
}

# Minimal palette: one background, two text levels, thin dividers.
# Status colors are used only for the days left, the status label and errors.
THEMES = {
    "light": {
        "bg": "#FFFFFF", "text": "#111111", "muted": "#6B7280", "line": "#ECECEC",
        "hover": "#F4F4F5", "field": "#F4F4F5",
        "accent": "#111111", "accent_fg": "#FFFFFF",
        "ok": "#15803D", "warn": "#B45309", "bad": "#B91C1C",
    },
    "dark": {
        "bg": "#121212", "text": "#E7E7E7", "muted": "#9CA3AF", "line": "#262626",
        "hover": "#1C1C1C", "field": "#1C1C1C",
        "accent": "#E7E7E7", "accent_fg": "#121212",
        "ok": "#4ADE80", "warn": "#FBBF24", "bad": "#F87171",
    },
}

# Status labels shown in the UI: ok = valid, warn = expiring soon, bad = expired
STATUS_TEXT = {"ok": "ปกติ", "warn": "ใกล้หมดอายุ", "bad": "หมดอายุแล้ว"}
IS_WINDOWS = platform.system() == "Windows"


# ---------------------------------------------------------------- Windows certificate dialog
def show_windows_cert_dialog(der, hwnd=0, title=None):
    """
    Open the standard Windows certificate dialog for a DER-encoded certificate.

    Calls CRYPT32.dll and CRYPTUI.dll through ctypes, so no extra package is needed.
    hwnd is the parent window handle; title is the dialog caption.
    """
    import ctypes
    from ctypes import wintypes

    # Constants from wincrypt.h / cryptuiapi.h
    X509_ASN_ENCODING = 0x00000001
    PKCS_7_ASN_ENCODING = 0x00010000
    CERT_STORE_CERTIFICATE_CONTEXT = 1

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    cryptui = ctypes.WinDLL("cryptui", use_last_error=True)

    # Declare the signatures so 64-bit pointers are not truncated to int
    crypt32.CertCreateCertificateContext.argtypes = [wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
    crypt32.CertCreateCertificateContext.restype = ctypes.c_void_p
    crypt32.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
    crypt32.CertFreeCertificateContext.restype = wintypes.BOOL
    cryptui.CryptUIDlgViewContext.argtypes = [
        wintypes.DWORD,    # dwContextType
        ctypes.c_void_p,   # pvContext (the certificate)
        wintypes.HWND,     # hwnd (parent window)
        wintypes.LPCWSTR,  # pwszTitle (dialog caption)
        wintypes.DWORD,    # flags
        ctypes.c_void_p,   # reserved
    ]
    cryptui.CryptUIDlgViewContext.restype = wintypes.BOOL

    # Turn the DER bytes into a certificate context that Windows understands
    buf = (ctypes.c_ubyte * len(der)).from_buffer_copy(der)
    ctx = crypt32.CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, buf, len(der))
    if not ctx:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        # Modal: this call returns only after the user closes the dialog
        cryptui.CryptUIDlgViewContext(CERT_STORE_CERTIFICATE_CONTEXT, ctx, hwnd, title, 0, None)
    finally:
        crypt32.CertFreeCertificateContext(ctx)  # always release the context


# ---------------------------------------------------------------- Token access
def read_token(lib_path):
    """Return (token info, list of certificates) from the first token plugged in."""
    lib = PyKCS11Lib()
    lib.load(lib_path)

    slots = lib.getSlotList(tokenPresent=True)
    if not slots:
        raise RuntimeError("ไม่พบ USB Token — เสียบ token แล้วกด ↻")

    slot = slots[0]  # only the first token is read
    info = lib.getTokenInfo(slot)
    token = {
        "label": info.label.strip(),
        "model": info.model.strip(),
        "serial": info.serialNumber.strip(),
    }

    certs = []
    session = lib.openSession(slot)  # certificates are public objects, so no login is needed
    try:
        for obj in session.findObjects([(CKA_CLASS, CKO_CERTIFICATE)]):
            der, label = session.getAttributeValue(obj, [CKA_VALUE, CKA_LABEL])
            cert = x509.load_der_x509_certificate(bytes(der))
            certs.append({
                "label": label,
                "name": _get_cn(cert.subject),
                "issuer": _get_cn(cert.issuer),
                "not_before": cert.not_valid_before_utc,
                "not_after": cert.not_valid_after_utc,
                "serial": format(cert.serial_number, "X"),
                "der": bytes(der),  # raw certificate, passed to the Windows dialog
            })
    finally:
        session.closeSession()

    # Soonest to expire first
    certs.sort(key=lambda c: c["not_after"])
    return token, certs


def _get_cn(name):
    """Return the Common Name, or the full distinguished name if there is none."""
    try:
        return name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    except IndexError:
        return name.rfc4514_string()


def evaluate(cert, warn_days):
    """Return (status, days left). Days are negative once the certificate has expired."""
    delta = cert["not_after"] - datetime.now(timezone.utc)
    if delta.total_seconds() < 0:
        return "bad", min(delta.days, -1)
    if delta.days < warn_days:
        return "warn", delta.days
    return "ok", delta.days


# ---------------------------------------------------------------- User interface
class App(tk.Tk):
    """Main window. The UI is rebuilt from the state below whenever that state changes."""

    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("720x540")
        self.minsize(560, 420)

        self.theme_name = "light"
        self.lib_path = tk.StringVar(value=LIB_PATHS.get(platform.system(), ""))
        self.warn_days = tk.StringVar(value=str(DEFAULT_WARN_DAYS))
        self.show_settings = False

        self.token = None
        self.certs = []
        self.error = None
        self.last_read = ""
        self.selected = set()   # indexes of the selected certificates
        self.checked_at = {}    # index -> time it was last checked
        self.result_text = ""

        self._make_fonts()
        self.reload(rebuild=False)
        self.build()

    # ---------- Fonts: prefer Leelawadee UI (clearer Thai), then Segoe UI, then Tahoma
    def _make_fonts(self):
        families = set(tkfont.families(self))
        base = next((f for f in ("Leelawadee UI", "Segoe UI", "Tahoma") if f in families), "TkDefaultFont")
        self.f_title = tkfont.Font(family=base, size=15, weight="bold")
        self.f_body = tkfont.Font(family=base, size=10)
        self.f_name = tkfont.Font(family=base, size=11)
        self.f_small = tkfont.Font(family=base, size=9)
        self.f_days = tkfont.Font(family=base, size=13, weight="bold")
        self.f_icon = tkfont.Font(family=base, size=12)

    @property
    def t(self):
        """Colors of the current theme."""
        return THEMES[self.theme_name]

    # ---------- Reusable widgets
    def _text_button(self, parent, text, command, font=None, fg=None):
        """Borderless text button that darkens or lightens on hover."""
        t = self.t
        b = tk.Button(parent, text=text, command=command, font=font or self.f_body,
                      fg=fg or t["muted"], bg=t["bg"], activeforeground=t["text"],
                      activebackground=t["hover"], relief="flat", bd=0, padx=8, pady=4,
                      highlightthickness=0, cursor="hand2")
        b.bind("<Enter>", lambda e: b.configure(fg=t["text"]))
        b.bind("<Leave>", lambda e: b.configure(fg=fg or t["muted"]))
        return b

    def _line(self, parent):
        """One-pixel horizontal divider."""
        return tk.Frame(parent, height=1, bg=self.t["line"])

    # ---------- Layout
    def build(self):
        """Destroy and redraw the whole window (after a theme, selection or data change)."""
        t = self.t
        for w in self.winfo_children():
            w.destroy()
        self.configure(bg=t["bg"])

        root = tk.Frame(self, bg=t["bg"])
        root.pack(fill="both", expand=True, padx=PAD, pady=(PAD - 4, 16))

        # Header: title and three buttons (packed right to left)
        head = tk.Frame(root, bg=t["bg"])
        head.pack(fill="x")
        tk.Label(head, text="ใบรับรอง", font=self.f_title, fg=t["text"], bg=t["bg"]).pack(side="left")
        self._text_button(head, "↻", self.reload, font=self.f_icon).pack(side="right")
        self._text_button(head, "☾" if self.theme_name == "light" else "☀",
                          self.toggle_theme, font=self.f_icon).pack(side="right")
        self._text_button(head, "ตั้งค่า", self.toggle_settings).pack(side="right")

        if self.token:
            sub = f"{self.token['model'] or self.token['label']}  ·  S/N {self.token['serial']}  ·  อ่านเมื่อ {self.last_read}"
        else:
            sub = "ไม่ได้เชื่อมต่อ token"
        tk.Label(root, text=sub, font=self.f_small, fg=t["muted"], bg=t["bg"], anchor="w").pack(fill="x", pady=(2, 0))

        # Settings panel, hidden until the settings button is clicked
        if self.show_settings:
            self._build_settings(root)

        tk.Frame(root, height=14, bg=t["bg"]).pack()
        self._line(root).pack(fill="x")

        # Scrollable certificate list
        self.list_wrap = tk.Frame(root, bg=t["bg"])
        self.list_wrap.pack(fill="both", expand=True)
        self._build_list()

        # Footer: select all, result summary, check button
        self._line(root).pack(fill="x")
        foot = tk.Frame(root, bg=t["bg"])
        foot.pack(fill="x", pady=(12, 0))

        n, total = len(self.selected), len(self.certs)
        all_on = total > 0 and n == total
        self._text_button(foot, "ยกเลิกทั้งหมด" if all_on else "เลือกทั้งหมด", self.toggle_all).pack(side="left")
        tk.Label(foot, text=self.result_text or f"เลือก {n} จาก {total}", font=self.f_small,
                 fg=t["muted"], bg=t["bg"]).pack(side="left", padx=(8, 0))

        check = tk.Button(foot, text=f"ตรวจ ({n})", command=self.check_selected, font=self.f_body,
                          fg=t["accent_fg"], bg=t["accent"], activeforeground=t["accent_fg"],
                          activebackground=t["muted"], disabledforeground=t["muted"],
                          relief="flat", bd=0, padx=18, pady=6, highlightthickness=0,
                          cursor="hand2" if n else "arrow", state="normal" if n else "disabled")
        if not n:
            check.configure(bg=t["field"])
        check.pack(side="right")

    def _build_settings(self, root):
        """Draw the settings panel: warning threshold and PKCS#11 library path."""
        t = self.t
        box = tk.Frame(root, bg=t["bg"])
        box.pack(fill="x", pady=(14, 0))

        row1 = tk.Frame(box, bg=t["bg"])
        row1.pack(fill="x", pady=2)
        tk.Label(row1, text="เตือนเมื่อเหลือน้อยกว่า", font=self.f_small, fg=t["muted"], bg=t["bg"]).pack(side="left")
        spin = tk.Spinbox(row1, from_=1, to=365, textvariable=self.warn_days, width=5, font=self.f_body,
                          fg=t["text"], bg=t["field"], buttonbackground=t["field"], relief="flat",
                          bd=0, highlightthickness=0, insertbackground=t["text"], justify="center",
                          command=self._build_list)
        spin.pack(side="left", padx=8, ipady=3)
        spin.bind("<KeyRelease>", lambda e: self._build_list())
        tk.Label(row1, text="วัน", font=self.f_small, fg=t["muted"], bg=t["bg"]).pack(side="left")

        row2 = tk.Frame(box, bg=t["bg"])
        row2.pack(fill="x", pady=(8, 2))
        tk.Label(row2, text="PKCS#11", font=self.f_small, fg=t["muted"], bg=t["bg"]).pack(side="left")
        tk.Entry(row2, textvariable=self.lib_path, font=self.f_small, fg=t["text"], bg=t["field"],
                 relief="flat", bd=0, highlightthickness=0, insertbackground=t["text"]
                 ).pack(side="left", fill="x", expand=True, padx=8, ipady=5)
        self._text_button(row2, "โหลด", self.reload, fg=t["text"]).pack(side="left")

    def _build_list(self):
        """Redraw the certificate list, e.g. after the warning threshold changes."""
        t = self.t
        for w in self.list_wrap.winfo_children():
            w.destroy()
        # Drop the old wheel binding, which points at the canvas just destroyed
        self.unbind_all("<MouseWheel>")

        if self.error or not self.certs:
            msg = self.error or "ไม่พบใบรับรองใน token นี้"
            tk.Label(self.list_wrap, text=msg, font=self.f_body, bg=t["bg"],
                     fg=t["bad"] if self.error else t["muted"], wraplength=520, justify="left"
                     ).pack(anchor="w", pady=20)
            return

        # Tkinter frames cannot scroll, so the rows live in a frame inside a canvas
        canvas = tk.Canvas(self.list_wrap, bg=t["bg"], highlightthickness=0, bd=0)
        inner = tk.Frame(canvas, bg=t["bg"])
        win = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win, width=e.width))
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(int(-e.delta / 120), "units"))
        canvas.pack(fill="both", expand=True)

        warn = self._warn_days()
        for i, c in enumerate(self.certs):
            status, days = evaluate(c, warn)
            self._build_row(inner, i, c, status, days)
            if i < len(self.certs) - 1:
                self._line(inner).pack(fill="x")

    def _build_row(self, parent, i, c, status, days):
        """Draw one certificate row: checkbox, name and details, days left."""
        t = self.t
        row = tk.Frame(parent, bg=t["bg"])
        row.pack(fill="x", pady=12)

        var = tk.IntVar(value=1 if i in self.selected else 0)
        tk.Checkbutton(row, variable=var, command=lambda: self.set_selected(i, var.get()),
                       bg=t["bg"], activebackground=t["bg"], selectcolor=t["field"], fg=t["text"],
                       activeforeground=t["text"], relief="flat", bd=0, highlightthickness=0,
                       cursor="hand2").pack(side="left", anchor="n", pady=(2, 0))

        # Right: days left, status label and a link to view the certificate
        right = tk.Frame(row, bg=t["bg"])
        right.pack(side="right", anchor="n")
        days_txt = f"{days} วัน" if days >= 0 else f"เกิน {-days} วัน"
        tk.Label(right, text=days_txt, font=self.f_days, fg=t[status], bg=t["bg"]).pack(anchor="e")
        tk.Label(right, text=STATUS_TEXT[status], font=self.f_small, fg=t[status], bg=t["bg"]).pack(anchor="e")
        self._text_button(right, "ดูใบรับรอง", lambda: self.show_detail(i), font=self.f_small
                          ).pack(anchor="e", pady=(2, 0))

        # Middle: name, then issuer, expiry date and last check time
        mid = tk.Frame(row, bg=t["bg"])
        mid.pack(side="left", fill="x", expand=True, padx=(10, 12))
        name = tk.Label(mid, text=c["name"], font=self.f_name, fg=t["text"], bg=t["bg"],
                        anchor="w", cursor="hand2")
        name.pack(fill="x")
        meta = f"{c['issuer']}  ·  หมดอายุ {c['not_after'].astimezone().strftime('%d/%m/%Y')}"
        if i in self.checked_at:
            meta += f"  ·  ✓ ตรวจแล้ว {self.checked_at[i]}"
        tk.Label(mid, text=meta, font=self.f_small, fg=t["muted"], bg=t["bg"], anchor="w").pack(fill="x")

        # Click the name to toggle selection, double-click to view details
        name.bind("<Button-1>", lambda e: self.set_selected(i, i not in self.selected))
        name.bind("<Double-Button-1>", lambda e: self.show_detail(i))

    # ---------- Actions
    def _warn_days(self):
        """Return the warning threshold, or the default if the input is not a positive number."""
        try:
            n = int(self.warn_days.get())
            return n if n > 0 else DEFAULT_WARN_DAYS
        except ValueError:
            return DEFAULT_WARN_DAYS

    def reload(self, rebuild=True):
        """Read the token again and reset the selection and check results."""
        try:
            self.token, self.certs = read_token(self.lib_path.get())
            self.error = None
        except Exception as e:  # noqa: BLE001
            self.token, self.certs = None, []
            self.error = f"อ่าน token ไม่ได้ — {e}"
        self.selected = set(range(len(self.certs)))  # select everything by default
        self.checked_at = {}
        self.result_text = ""
        self.last_read = datetime.now().strftime("%d/%m/%Y %H:%M")
        if rebuild:
            self.build()

    def toggle_theme(self):
        """Switch between the light and dark themes."""
        self.theme_name = "dark" if self.theme_name == "light" else "light"
        self.build()

    def toggle_settings(self):
        """Show or hide the settings panel."""
        self.show_settings = not self.show_settings
        self.build()

    def set_selected(self, i, on):
        """Select or deselect certificate i."""
        if on:
            self.selected.add(i)
        else:
            self.selected.discard(i)
        self.result_text = ""
        self.build()

    def toggle_all(self):
        """Select every certificate, or clear the selection if all are selected."""
        total = len(self.certs)
        self.selected = set() if len(self.selected) == total else set(range(total))
        self.result_text = ""
        self.build()

    def check_selected(self):
        """Check only the selected certificates and show the summary in the footer."""
        warn = self._warn_days()
        now = datetime.now().strftime("%H:%M")
        counts = {"ok": 0, "warn": 0, "bad": 0}
        for i in sorted(self.selected):
            status, _ = evaluate(self.certs[i], warn)
            counts[status] += 1
            self.checked_at[i] = now
        parts = [f"{counts[k]} {STATUS_TEXT[k]}" for k in ("bad", "warn", "ok") if counts[k]]
        self.result_text = f"ตรวจแล้ว {len(self.selected)} ใบ — " + " · ".join(parts)
        self.build()

    def show_detail(self, i):
        """Show the details of certificate i."""
        c = self.certs[i]
        # Windows: use the standard dialog (General / Details / Certification Path tabs)
        if IS_WINDOWS:
            try:
                hwnd = int(self.wm_frame(), 16)  # our window handle, so the dialog stays on top of it
                show_windows_cert_dialog(c["der"], hwnd, c["name"])
                return
            except Exception as e:  # noqa: BLE001 - fall back to the plain message box
                print(f"เปิดหน้าต่างใบรับรองของ Windows ไม่ได้: {e}")

        # Other systems, or if the Windows dialog failed: show the details as text
        fmt = "%d/%m/%Y %H:%M"
        messagebox.showinfo(APP_TITLE, (
            f"{c['name']}\n\n"
            f"Label:     {c['label']}\n"
            f"ออกโดย:   {c['issuer']}\n"
            f"Serial:    {c['serial']}\n"
            f"เริ่มใช้:    {c['not_before'].astimezone().strftime(fmt)}\n"
            f"หมดอายุ:  {c['not_after'].astimezone().strftime(fmt)}"
        ))


if __name__ == "__main__":
    App().mainloop()
