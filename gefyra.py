# -*- coding: utf-8 -*-
"""Γέφυρα - δικό σου πρόγραμμα για αρχεία κινητού <-> υπολογιστή.

Τρέχει στον υπολογιστή, δείχνει τους φακέλους του στο κινητό (με PIN),
δέχεται ανεβάσματα, δίνει λήψεις και προβολή φωτογραφιών / PDF / βίντεο.
"""
import hashlib
import hmac
import json
import os
import secrets
import socket
import string
import sys
import threading
import time
import webbrowser
from pathlib import Path

from flask import Flask, Response, abort, jsonify, request, send_file

APP_NAME = "Γέφυρα"
PORT = int(os.environ.get("GEFYRA_PORT", "8765"))
IS_WIN = os.name == "nt"

if IS_WIN:
    CONF_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / "Gefyra"
else:
    CONF_DIR = Path(os.environ.get("GEFYRA_CONF", str(Path.home() / ".gefyra")))
CONF_DIR.mkdir(parents=True, exist_ok=True)
CONF_FILE = CONF_DIR / "config.json"
LOG_FILE = CONF_DIR / "gefyra.log"
INBOX = Path(os.environ.get("GEFYRA_INBOX", str(Path.home() / "Documents" / "CLAUDE" / "Από κινητό")))


def log(msg):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except Exception:
        pass


# ---------------------------------------------------------------- config
def load_conf():
    try:
        return json.loads(CONF_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_conf(c):
    tmp = CONF_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(c, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, CONF_FILE)


CONF = load_conf()
CONF.setdefault("tokens", {})
LOCK = threading.Lock()


def hash_pin(pin, salt):
    return hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), 200_000).hex()


def pin_is_set():
    return bool(CONF.get("pin_hash"))


# brute-force protection: 5 wrong PINs -> 5 minutes lock (per whole server)
FAILS = {"n": 0, "until": 0.0}


# ---------------------------------------------------------------- paths
def places():
    home = Path.home()
    out = []

    def add(label, p, icon):
        p = Path(p)
        if p.exists():
            out.append({"label": label, "path": str(p), "icon": icon})

    INBOX.mkdir(parents=True, exist_ok=True)
    add("Από κινητό", INBOX, "📥")
    add("CLAUDE", home / "Documents" / "CLAUDE", "⭐")
    add("Επιφάνεια εργασίας", home / "Desktop", "🖥")
    add("Έγγραφα", home / "Documents", "📄")
    add("Λήψεις", home / "Downloads", "⬇")
    add("Εικόνες", home / "Pictures", "🖼")
    add("Βίντεο", home / "Videos", "🎬")
    add("OneDrive", home / "Documents" / "CLAUDE" / "OneDrive", "☁")
    if IS_WIN:
        for d in string.ascii_uppercase:
            root = f"{d}:\\"
            if os.path.exists(root):
                out.append({"label": f"Δίσκος {d}:", "path": root, "icon": "💽"})
    else:
        out.append({"label": "Δίσκος /", "path": "/", "icon": "💽"})
    return out


def safe_path(p):
    if not p:
        abort(400, "Λείπει η διαδρομή")
    path = Path(p)
    if not path.is_absolute():
        abort(400, "Μη έγκυρη διαδρομή")
    return path.resolve()


BAD_CHARS = set('<>:"/\\|?*') | {chr(i) for i in range(32)}


def clean_name(name):
    name = (name or "").strip().strip(".")
    name = "".join(c for c in name if c not in BAD_CHARS)
    if not name:
        abort(400, "Μη έγκυρο όνομα")
    return name[:200]


def unique(path):
    if not path.exists():
        return path
    stem, suf = path.stem, path.suffix
    i = 1
    while True:
        cand = path.with_name(f"{stem} ({i}){suf}")
        if not cand.exists():
            return cand
        i += 1


# ---------------------------------------------------------------- app
def resource(name):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = None  # no size limit for uploads


def is_local():
    return request.remote_addr in ("127.0.0.1", "::1")


def authed():
    tok = request.cookies.get("gefyra")
    if not tok:
        return False
    with LOCK:
        info = CONF["tokens"].get(hashlib.sha256(tok.encode()).hexdigest())
    return bool(info)


@app.before_request
def guard():
    open_paths = ("/", "/api/state", "/api/login", "/api/setup", "/manifest.json", "/icon.png")
    if request.path in open_paths:
        return None
    if not authed():
        return jsonify(error="Χρειάζεται σύνδεση"), 401
    return None


@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    if request.path == "/" or request.path.startswith("/api/") and r.mimetype == "application/json":
        r.headers["Cache-Control"] = "no-store"
    return r


@app.get("/")
def index():
    return send_file(resource("index.html"), mimetype="text/html")


@app.get("/manifest.json")
def manifest():
    return jsonify(name=APP_NAME, short_name=APP_NAME, start_url="/", display="standalone",
                   background_color="#0f1b33", theme_color="#0f1b33",
                   icons=[{"src": "/icon.png", "sizes": "512x512", "type": "image/png"}])


@app.get("/icon.png")
def icon():
    return send_file(resource("icon.png"), mimetype="image/png")


@app.get("/api/state")
def state():
    return jsonify(pinSet=pin_is_set(), loggedIn=authed(), local=is_local(),
                   pc=socket.gethostname(), locked=max(0, int(FAILS["until"] - time.time())))


@app.post("/api/setup")
def setup():
    if pin_is_set():
        abort(403, "Το PIN έχει ήδη οριστεί")
    if not is_local():
        abort(403, "Το PIN ορίζεται μόνο από τον ίδιο τον υπολογιστή")
    pin = str((request.get_json(silent=True) or {}).get("pin", ""))
    if not (pin.isdigit() and 4 <= len(pin) <= 12):
        abort(400, "Το PIN θέλει 4 έως 12 ψηφία")
    salt = secrets.token_hex(16)
    with LOCK:
        CONF["salt"], CONF["pin_hash"] = salt, hash_pin(pin, salt)
        save_conf(CONF)
    log("PIN set")
    return login_ok()


def login_ok():
    tok = secrets.token_urlsafe(32)
    with LOCK:
        CONF["tokens"][hashlib.sha256(tok.encode()).hexdigest()] = {
            "t": int(time.time()), "ua": request.headers.get("User-Agent", "")[:120]}
        save_conf(CONF)
    r = jsonify(ok=True)
    r.set_cookie("gefyra", tok, max_age=3600 * 24 * 365, httponly=True, samesite="Strict",
                 secure=request.is_secure)
    return r


@app.post("/api/login")
def login():
    now = time.time()
    if now < FAILS["until"]:
        return jsonify(error=f"Πολλές λάθος προσπάθειες. Ξαναδοκίμασε σε {int(FAILS['until'] - now) // 60 + 1} λεπτά."), 429
    if not pin_is_set():
        abort(400, "Δεν έχει οριστεί PIN")
    pin = str((request.get_json(silent=True) or {}).get("pin", ""))
    if hmac.compare_digest(hash_pin(pin, CONF["salt"]), CONF["pin_hash"]):
        FAILS["n"] = 0
        log(f"login ok from {request.remote_addr}")
        return login_ok()
    FAILS["n"] += 1
    log(f"wrong PIN from {request.remote_addr}")
    if FAILS["n"] >= 5:
        FAILS["n"], FAILS["until"] = 0, now + 300
    time.sleep(1)
    return jsonify(error="Λάθος PIN"), 403


@app.post("/api/logout")
def logout():
    tok = request.cookies.get("gefyra", "")
    with LOCK:
        CONF["tokens"].pop(hashlib.sha256(tok.encode()).hexdigest(), None)
        save_conf(CONF)
    r = jsonify(ok=True)
    r.delete_cookie("gefyra")
    return r


@app.get("/api/places")
def api_places():
    return jsonify(places=places(), inbox=str(INBOX))


@app.get("/api/list")
def api_list():
    p = safe_path(request.args.get("path"))
    if not p.is_dir():
        abort(404, "Ο φάκελος δεν βρέθηκε")
    items = []
    try:
        entries = list(os.scandir(p))
    except PermissionError:
        abort(403, "Δεν επιτρέπεται η πρόσβαση σε αυτόν τον φάκελο")
    for e in entries:
        name = e.name
        if name.startswith(".") or name.lower() in ("desktop.ini", "thumbs.db", "$recycle.bin", "system volume information"):
            continue
        try:
            st = e.stat()
            isdir = e.is_dir()
        except OSError:
            continue
        items.append({"name": name, "dir": isdir, "size": 0 if isdir else st.st_size, "mtime": int(st.st_mtime)})
    items.sort(key=lambda x: (not x["dir"], x["name"].lower()))
    parent = str(p.parent) if p.parent != p else None
    return jsonify(path=str(p), parent=parent, items=items)


@app.get("/api/file")
def api_file():
    p = safe_path(request.args.get("path"))
    if not p.is_file():
        abort(404, "Το αρχείο δεν βρέθηκε")
    dl = request.args.get("dl") == "1"
    return send_file(p, as_attachment=dl, download_name=p.name, conditional=True, max_age=0)


@app.post("/api/upload")
def api_upload():
    folder = safe_path(request.args.get("path"))
    if not folder.is_dir():
        abort(404, "Ο φάκελος δεν βρέθηκε")
    saved = []
    for f in request.files.getlist("files"):
        name = clean_name(os.path.basename(f.filename or "αρχείο"))
        dest = unique(folder / name)
        part = dest.with_name(dest.name + ".gefyra-part")
        f.save(part)
        os.replace(part, dest)
        saved.append(dest.name)
    log(f"upload {len(saved)} -> {folder}")
    return jsonify(saved=saved)


@app.post("/api/mkdir")
def api_mkdir():
    d = request.get_json(silent=True) or {}
    folder = safe_path(d.get("path"))
    new = unique(folder / clean_name(d.get("name")))
    new.mkdir()
    return jsonify(path=str(new))


@app.post("/api/rename")
def api_rename():
    d = request.get_json(silent=True) or {}
    p = safe_path(d.get("path"))
    if not p.exists():
        abort(404, "Δεν βρέθηκε")
    new = p.with_name(clean_name(d.get("name")))
    if new.exists():
        abort(409, "Υπάρχει ήδη αρχείο με αυτό το όνομα")
    p.rename(new)
    return jsonify(path=str(new))


@app.post("/api/delete")
def api_delete():
    d = request.get_json(silent=True) or {}
    p = safe_path(d.get("path"))
    if not p.exists():
        abort(404, "Δεν βρέθηκε")
    if p.parent == p:
        abort(400, "Δεν διαγράφεται ολόκληρος δίσκος")
    from send2trash import send2trash  # goes to the Recycle Bin, not gone forever
    send2trash(str(p))
    log(f"to recycle bin: {p}")
    return jsonify(ok=True)


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(409)
def err(e):
    return jsonify(error=getattr(e, "description", str(e))), e.code


@app.errorhandler(Exception)
def err500(e):
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException):
        return jsonify(error=e.description), e.code
    log(f"error: {e!r}")
    return jsonify(error=f"Σφάλμα: {e}"), 500


# ---------------------------------------------------------------- windows extras
def install_autostart():
    """Start with Windows (only for the packaged .exe)."""
    if not (IS_WIN and getattr(sys, "frozen", False)):
        return
    try:
        import winreg
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, "Gefyra", 0, winreg.REG_SZ, f'"{sys.executable}"')
        winreg.CloseKey(k)
    except Exception as e:
        log(f"autostart failed: {e!r}")


def already_running():
    s = socket.socket()
    try:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", PORT)) == 0
    finally:
        s.close()


def run_tray():
    try:
        import pystray
        from PIL import Image
    except Exception:
        return False
    img = Image.open(resource("icon.png"))

    def open_page(*_):
        webbrowser.open(f"http://127.0.0.1:{PORT}/")

    def quit_app(icon, *_):
        icon.stop()
        os._exit(0)

    menu = pystray.Menu(pystray.MenuItem("Άνοιγμα Γέφυρας", open_page, default=True),
                        pystray.MenuItem("Κλείσιμο", quit_app))
    pystray.Icon("Gefyra", img, APP_NAME, menu).run()
    return True


def main():
    if already_running():
        webbrowser.open(f"http://127.0.0.1:{PORT}/")
        return
    install_autostart()
    from waitress import serve
    t = threading.Thread(target=lambda: serve(app, host="0.0.0.0", port=PORT, threads=8,
                                               max_request_body_size=1 << 40, channel_timeout=600), daemon=True)
    t.start()
    log(f"started on port {PORT}")
    if not pin_is_set():
        time.sleep(1)
        webbrowser.open(f"http://127.0.0.1:{PORT}/")
    if "--no-tray" in sys.argv or not run_tray():
        t.join()


if __name__ == "__main__":
    main()
