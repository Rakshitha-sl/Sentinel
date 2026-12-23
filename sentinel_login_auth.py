"""
Sentinel login gate (self-contained, standard library only).

Put this file in the SAME folder as file_monitor.py. It adds a login page in
front of the Sentinel dashboard WITHOUT touching any monitoring feature.

What it does
  * Not logged in  -> http://127.0.0.1:8765 shows sentinel_login.html
  * Logged in      -> the normal dashboard is shown (cookie session, 12 h)
  * Every /api/... route (except /api/login/...) needs that session
  * First run      -> the login page asks you to CREATE a username + password
                      and shows a one-time RECOVERY CODE
  * Forgot it?     -> "Forgot password?" + recovery code = set a new password
  * Face + blink   -> COMPULSORY. First time = your face is registered ONCE
                      (5 samples). After that ONLY that face is allowed: every
                      live sample must match the registered face (strict).
  * Log out        -> a "LOG OUT" button (top right of the dashboard) ends the session
  * Login Registry -> a separate tab (button "Login Registry" on the dashboard,
                      or http://127.0.0.1:8765/login-registry) listing every
                      login attempt: time, who, result and the captured photo.
                      Photos are stored in  evidence_vault/login_records/
  * Brute force    -> 3 wrong tries lock the login (15 s, then 30 s, 60 s ...)

Login data is stored in sentinel_login.json (PBKDF2-hashed, never plain text).
The registry is stored in evidence_vault/login_records/login_registry.json.
This is separate from the Evidence password / OTP, which keep working as before.
"""
import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs

BASE_FOLDER = os.path.dirname(os.path.abspath(__file__))
LOGIN_FILE = os.path.join(BASE_FOLDER, "sentinel_login.json")
LOGIN_PAGE = os.path.join(BASE_FOLDER, "sentinel_login.html")
DASHBOARD_FILE = os.path.join(BASE_FOLDER, "sentinel_dashboard.html")
# The registry and the captured photos live INSIDE evidence_vault/ (a hidden folder that
# file_monitor.py already ignores), so saving a photo never raises a fake file alert.
PHOTO_DIR = os.path.join(BASE_FOLDER, "evidence_vault", "login_records")   # captured photos
LOG_FILE = os.path.join(PHOTO_DIR, "login_registry.json")                  # the login registry
LEGACY_LOG_FILE = os.path.join(BASE_FOLDER, "sentinel_login_log.json")     # older versions
LEGACY_PHOTO_DIR = os.path.join(BASE_FOLDER, "sentinel_faces")             # older versions

# The dashboard now has its own "Login Registry" tab and "Log out" button, so nothing needs
# to be added to the page. (True = also add a floating button to an OLD dashboard file.)
INJECT_REGISTRY_TAB = False

COOKIE_NAME = "sentinel_session"
SESSION_SECONDS = 12 * 3600
LOCK_AFTER_FAILS = 3
LOCK_BASE_SECONDS = 15
LOCK_MAX_SECONDS = 300
PBKDF2_ROUNDS = 200000
FACE_THRESHOLD = 0.45           # EVERY live sample must be this close (or closer) to a registered sample.
                                # lower = stricter (library default is 0.6; 0.45 keeps other people out)
ENROLL_CONSISTENCY = 0.45       # the samples taken at registration must all be the same face
PENDING_SECONDS = 300           # time allowed between the password step and the face step
PENDING_COOKIE = "sentinel_pending"
MAX_LOG = 1000                  # registry entries kept (oldest are deleted with their photo)
MAX_PHOTO_BYTES = 400 * 1024    # one photo is ~15-30 KB, this is only a safety limit
PHOTO_ID_RE = re.compile(r"\d{8}-\d{6}-[0-9a-f]{8}")
RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no 0/O/1/I confusion
DASHBOARD_PATHS = ("/", "/index.html", "/sentinel_dashboard.html")
REGISTRY_PATHS = ("/login-registry", "/login-registry.html", "/face-log", "/face-log.html")

_lock = threading.RLock()
_sessions = {}                                   # token -> expiry time
_fail = {"count": 0, "rounds": 0, "until": 0.0}
_pending = {}                                    # token -> {"exp":..., "user":...}  (password ok, face still needed)


# ---------- storage ----------

def _load():
    try:
        with open(LOGIN_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(data):
    temp = LOGIN_FILE + ".tmp"
    try:
        with open(temp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, LOGIN_FILE)
        return True
    except OSError:
        try:
            if os.path.exists(temp):
                os.remove(temp)
        except OSError:
            pass
        return False


def _hash(secret, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", str(secret).encode("utf-8"), str(salt).encode("utf-8"), PBKDF2_ROUNDS
    ).hex()


def _configured(data=None):
    data = _load() if data is None else data
    return bool(data.get("username") and data.get("salt") and data.get("password_hash"))


def _norm_code(code):
    return re.sub(r"[^A-Z0-9]", "", str(code or "").upper())


def _make_record(username, password):
    """New login record + a fresh recovery code (returned in readable form)."""
    raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(16))
    pretty = "-".join(raw[i:i + 4] for i in range(0, 16, 4))
    salt, rsalt = secrets.token_hex(16), secrets.token_hex(16)
    record = {
        "username": username,
        "salt": salt,
        "password_hash": _hash(password, salt),
        "recovery_salt": rsalt,
        "recovery_hash": _hash(raw, rsalt),
        "updated": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    return record, pretty


# ---------- lockout ----------

def _locked_for():
    with _lock:
        return int(math.ceil(max(0.0, _fail["until"] - time.time())))


def _register_fail():
    """Returns (lock_seconds, attempts_left)."""
    with _lock:
        _fail["count"] += 1
        if _fail["count"] >= LOCK_AFTER_FAILS:
            seconds = min(LOCK_BASE_SECONDS * (2 ** _fail["rounds"]), LOCK_MAX_SECONDS)
            _fail["until"] = time.time() + seconds
            _fail["rounds"] += 1
            _fail["count"] = 0
            return seconds, 0
        return 0, LOCK_AFTER_FAILS - _fail["count"]


def _register_ok():
    with _lock:
        _fail.update({"count": 0, "rounds": 0, "until": 0.0})


# ---------- sessions ----------

def _session_new():
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _lock:
        for t in [t for t, exp in _sessions.items() if exp < now]:
            del _sessions[t]
        _sessions[token] = now + SESSION_SECONDS
    return token


def _token_from(handler, name=COOKIE_NAME):
    raw = handler.headers.get("Cookie", "")
    if not raw:
        return ""
    try:
        jar = SimpleCookie()
        jar.load(raw)
        morsel = jar.get(name)
        return morsel.value if morsel else ""
    except Exception:
        return ""


def authed(handler):
    token = _token_from(handler)
    if not token:
        return False
    with _lock:
        expires = _sessions.get(token)
        if not expires or expires < time.time():
            _sessions.pop(token, None)
            return False
    return True


# ---------- face data ----------

def _clean_descriptor(value):
    """A face descriptor is exactly 128 finite numbers."""
    try:
        vec = [float(x) for x in value]
    except (TypeError, ValueError):
        return None
    if len(vec) != 128 or any(not math.isfinite(x) or abs(x) > 10 for x in vec):
        return None
    return [round(x, 6) for x in vec]


def _clean_descriptors(value, low, high):
    if not isinstance(value, list) or not (low <= len(value) <= high):
        return None
    out = []
    for v in value:
        c = _clean_descriptor(v)
        if c is None:
            return None
        out.append(c)
    return out


def _dist(a, b):
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def _enrolled(data):
    """The registered face samples (also understands the older single-vector format)."""
    faces = data.get("faces")
    if isinstance(faces, list) and faces:
        return faces
    old = data.get("face")
    if isinstance(old, list) and len(old) == 128:
        return [old]
    return []


def _face_matches(enrolled, live):
    """STRICT: every live sample must be close to at least one registered sample."""
    worst = max(min(_dist(e, v) for e in enrolled) for v in live)
    return worst <= FACE_THRESHOLD


# ---------- "password ok, face still needed" tokens ----------

def _pending_new(user=""):
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _lock:
        for t in [t for t, v in _pending.items() if v["exp"] < now]:
            del _pending[t]
        _pending[token] = {"exp": now + PENDING_SECONDS, "user": str(user)[:40]}
    return token


def _pending_info(handler):
    token = _token_from(handler, PENDING_COOKIE)
    with _lock:
        v = _pending.get(token)
        if token and v and v["exp"] > time.time():
            return v
    return None


def _pending_end(handler):
    with _lock:
        _pending.pop(_token_from(handler, PENDING_COOKIE), None)


# ---------- captured photos + login registry ----------

def _photo_path(pid):
    return os.path.join(PHOTO_DIR, pid + ".jpg")


def _find_photo(pid):
    """Path of a saved photo (also looks in the folder used by older versions)."""
    for folder in (PHOTO_DIR, LEGACY_PHOTO_DIR):
        path = os.path.join(folder, pid + ".jpg")
        if os.path.isfile(path):
            return path
    return None


def _remove_photo(pid):
    for folder in (PHOTO_DIR, LEGACY_PHOTO_DIR):
        try:
            os.remove(os.path.join(folder, pid + ".jpg"))
        except OSError:
            pass


def _save_photo(data_url):
    """Save one photo (JPEG data URL from the login page). Returns its id, or ""
    when the photo is missing/invalid, so a photo problem never breaks the login."""
    prefix = "data:image/jpeg;base64,"
    if not isinstance(data_url, str) or not data_url.startswith(prefix):
        return ""
    try:
        raw = base64.b64decode(data_url[len(prefix):], validate=True)
    except (ValueError, binascii.Error):
        return ""
    if not raw or len(raw) > MAX_PHOTO_BYTES or not raw.startswith(b"\xff\xd8\xff"):
        return ""
    try:
        os.makedirs(PHOTO_DIR, exist_ok=True)
        pid = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(4)
        with open(_photo_path(pid), "wb") as f:
            f.write(raw)
        return pid
    except OSError:
        return ""


def _load_log():
    for path in (LOG_FILE, LEGACY_LOG_FILE):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                return data
        except (OSError, ValueError):
            continue
    return []


def _save_log(items):
    temp = LOG_FILE + ".tmp"
    try:
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        with open(temp, "w", encoding="utf-8") as f:
            json.dump(items, f, indent=2, ensure_ascii=False)
        os.replace(temp, LOG_FILE)
        return True
    except OSError:
        return False


def _log(handler, event, user="", photo=""):
    """event = success | enrolled | password_failed | face_failed | reset"""
    entry = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "user": re.sub(r"[\x00-\x1f]", "", str(user))[:40],
        "event": event,
        "ip": str(handler.client_address[0]) if getattr(handler, "client_address", None) else "",
        "photo": photo or "",
    }
    with _lock:
        items = _load_log()
        items.append(entry)
        while len(items) > MAX_LOG:
            old = items.pop(0)
            if PHOTO_ID_RE.fullmatch(str(old.get("photo", ""))):
                _remove_photo(old["photo"])
        _save_log(items)


# ---------- responses ----------

def _json(handler, payload, status=200, cookie=None):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Cache-Control", "no-store")
    for c in ([cookie] if isinstance(cookie, str) else (cookie or [])):
        handler.send_header("Set-Cookie", c)
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


def _set_cookie(token, name=COOKIE_NAME):
    return f"{name}={token}; Path=/; HttpOnly; SameSite=Strict"


def _clear_cookie():
    return [f"{n}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" for n in (COOKIE_NAME, PENDING_COOKIE)]


def _serve_bytes(handler, data, ctype, status=200, cache="no-store"):
    handler.send_response(status)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Cache-Control", cache)
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


def _serve_login_page(handler):
    try:
        with open(LOGIN_PAGE, "rb") as f:
            data = f.read()
    except OSError:
        _serve_bytes(handler, b"sentinel_login.html was not found next to file_monitor.py",
                     "text/plain; charset=utf-8", 500)
        return
    _serve_bytes(handler, data, "text/html; charset=utf-8")


# The "Login Registry" button + slide-over panel that is added to the dashboard page.
TAB_SNIPPET = r"""
<style>
#sl-tools{position:fixed;top:10px;right:14px;z-index:99998;display:flex;gap:8px}
#sl-reg-btn,#sl-out-btn{background:#06182b;color:#9bd8f5;border:1px solid #27baff99;border-radius:18px;padding:7px 15px;cursor:pointer;font:600 12px Segoe UI,system-ui,Arial,sans-serif;letter-spacing:1px}
#sl-reg-btn:hover,#sl-out-btn:hover{border-color:#63e5ff;color:#fff}
#sl-out-btn:hover{border-color:#ff8e9b;color:#ff8e9b}
#sl-reg-pane{position:fixed;inset:0;z-index:99999;background:#030914;display:none;flex-direction:column}
#sl-reg-bar{display:flex;align-items:center;justify-content:space-between;padding:10px 16px;background:#06182b;border-bottom:1px solid #1c5f88;color:#7ddfff;font:700 13px Segoe UI,system-ui,Arial,sans-serif;letter-spacing:3px}
#sl-reg-x{background:none;border:1px solid #27baff99;color:#9bd8f5;border-radius:16px;padding:5px 14px;cursor:pointer;font:inherit;letter-spacing:1px}
#sl-reg-x:hover{border-color:#63e5ff;color:#fff}
#sl-reg-frame{flex:1;border:0;width:100%;background:#030914}
</style>
<div id="sl-tools"><button id="sl-reg-btn" type="button">LOGIN REGISTRY</button><button id="sl-out-btn" type="button">LOG OUT</button></div>
<div id="sl-reg-pane"><div id="sl-reg-bar"><span>LOGIN REGISTRY</span><button id="sl-reg-x" type="button">CLOSE</button></div><iframe id="sl-reg-frame" title="Login Registry"></iframe></div>
<script>
(function(){
  var b=document.getElementById("sl-reg-btn"),p=document.getElementById("sl-reg-pane"),f=document.getElementById("sl-reg-frame"),x=document.getElementById("sl-reg-x");
  function open(){f.src="/login-registry";p.style.display="flex"}
  function close(){p.style.display="none";f.src="about:blank"}
  b.onclick=open;x.onclick=close;
  document.getElementById("sl-out-btn").onclick=function(){
    fetch("/api/login/logout",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"}).catch(function(){}).then(function(){location.replace("/")});
  };
  document.addEventListener("keydown",function(e){if(e.key==="Escape"&&p.style.display==="flex")close()});
})();
</script>
"""


def _serve_dashboard_with_tab(handler):
    """Serve the dashboard with the Login Registry button added. Returns False
    (so the normal Sentinel code serves the dashboard) if the file can't be read."""
    try:
        with open(DASHBOARD_FILE, "rb") as f:
            data = f.read()
    except OSError:
        return False
    snippet = TAB_SNIPPET.encode("utf-8")
    i = data.lower().rfind(b"</body>")
    data = data + snippet if i < 0 else data[:i] + snippet + data[i:]
    _serve_bytes(handler, data, "text/html; charset=utf-8")
    return True


REGISTRY_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SENTINEL | Login Registry</title>
<style>
:root{--cyan:#63e5ff;--ok:#68e6b5;--warn:#ffbd70;--bad:#ff8e9b}
*{box-sizing:border-box}
body{margin:0;background:#030914;color:#eaf8ff;font-family:Segoe UI,system-ui,Arial,sans-serif;padding:22px}
h1{font-size:19px;letter-spacing:3px;margin:0 0 4px;color:#7ddfff}
.sub{color:#7298b5;font-size:12px;margin-bottom:16px}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:16px}
.chip{background:#06182b;border:1px solid #1c5f88;border-radius:10px;padding:10px 16px;min-width:120px}
.chip b{display:block;font-size:22px;color:#fff}.chip span{font-size:11px;letter-spacing:2px;color:#7298b5}
.chip.ok b{color:var(--ok)}.chip.bad b{color:var(--bad)}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
button{background:#06182b;color:#9bd8f5;border:1px solid #27baff66;border-radius:18px;padding:6px 14px;cursor:pointer;font:inherit;font-size:12px;letter-spacing:1px}
button:hover,button.on{border-color:var(--cyan);color:#fff}
.wrap{overflow-x:auto;border:1px solid #1c5f88;border-radius:12px}
table{width:100%;border-collapse:collapse;min-width:640px}
th{background:#06182b;color:#7ddfff;font-size:11px;letter-spacing:2px;text-align:left;padding:10px 12px}
td{padding:8px 12px;border-top:1px solid #0e3550;font-size:13px;vertical-align:middle}
tr:hover td{background:#061a2e}
.ph{width:56px;height:56px;border-radius:8px;object-fit:cover;background:#03101e;cursor:zoom-in;border:1px solid #1c5f88}
.nop{width:56px;height:56px;border-radius:8px;display:grid;place-items:center;color:#46647a;border:1px dashed #1c5f88}
.tag{display:inline-block;padding:2px 10px;border-radius:10px;font-size:11px;font-weight:700;letter-spacing:1px;color:#00101d}
.tag.ok{background:var(--ok)}.tag.bad{background:var(--bad)}.tag.warn{background:var(--warn)}
.empty{color:#7298b5;padding:34px;text-align:center}
#lb{position:fixed;inset:0;background:#000d;display:none;align-items:center;justify-content:center;z-index:9;cursor:zoom-out}
#lb img{max-width:90vw;max-height:90vh;border-radius:12px;border:2px solid #27baff}
</style></head><body>
<h1>LOGIN REGISTRY</h1>
<div class="sub">Every login attempt with time, who, result and the photo captured by the camera.</div>
<div class="stats" id="stats"></div>
<div class="bar" id="bar"></div>
<div class="wrap"><table><thead><tr><th>PHOTO</th><th>TIME</th><th>USER</th><th>RESULT</th><th>IP</th></tr></thead><tbody id="rows"></tbody></table></div>
<div id="lb"><img alt="Captured photo"></div>
<script>
const LAB={success:["LOGIN SUCCESS","ok"],enrolled:["FACE REGISTERED","ok"],password_failed:["WRONG PASSWORD","bad"],face_failed:["FACE FAILED","bad"],reset:["PASSWORD RESET","warn"]};
const isOk=e=>e==="success"||e==="enrolled";
let all=[],filter="all";
const bar=document.getElementById("bar"),rows=document.getElementById("rows"),stats=document.getElementById("stats"),lb=document.getElementById("lb");
[["all","ALL"],["ok","SUCCESS"],["bad","FAILED"]].forEach(([k,t])=>{const b=document.createElement("button");b.textContent=t;b.dataset.k=k;b.onclick=()=>{filter=k;draw()};bar.appendChild(b)});
const rf=document.createElement("button");rf.textContent="REFRESH";rf.onclick=load;bar.appendChild(rf);
const ex=document.createElement("button");ex.textContent="EXPORT CSV";ex.onclick=exportCsv;bar.appendChild(ex);
lb.onclick=()=>{lb.style.display="none"};
function chip(cls,n,t){const d=document.createElement("div");d.className="chip "+cls;const b=document.createElement("b");b.textContent=n;const s=document.createElement("span");s.textContent=t;d.appendChild(b);d.appendChild(s);stats.appendChild(d)}
function pick(){return all.filter(x=>filter==="all"||(filter==="ok"?isOk(x.event):!isOk(x.event)&&x.event!=="reset"))}
function draw(){
  bar.querySelectorAll("button[data-k]").forEach(b=>b.classList.toggle("on",b.dataset.k===filter));
  stats.textContent="";
  chip("",all.length,"TOTAL");chip("ok",all.filter(x=>isOk(x.event)).length,"SUCCESSFUL");chip("bad",all.filter(x=>x.event==="password_failed"||x.event==="face_failed").length,"FAILED");
  rows.textContent="";const list=pick();
  if(!list.length){const tr=document.createElement("tr"),td=document.createElement("td");td.colSpan=5;td.className="empty";td.textContent="No entries yet.";tr.appendChild(td);rows.appendChild(tr);return}
  for(const x of list){
    const tr=document.createElement("tr");
    const c1=document.createElement("td");
    if(x.photo){const i=document.createElement("img");i.className="ph";i.loading="lazy";i.alt="Captured photo";i.src="/api/login/photo?id="+encodeURIComponent(x.photo);
      i.onerror=()=>{const n=document.createElement("div");n.className="nop";n.textContent="-";i.replaceWith(n)};
      i.onclick=()=>{lb.querySelector("img").src=i.src;lb.style.display="flex"};c1.appendChild(i)}
    else{const n=document.createElement("div");n.className="nop";n.textContent="-";c1.appendChild(n)}
    const c2=document.createElement("td");c2.textContent=x.time;
    const c3=document.createElement("td");c3.textContent=x.user||"-";
    const c4=document.createElement("td");const l=LAB[x.event]||[String(x.event).toUpperCase(),"warn"];
    const t=document.createElement("span");t.className="tag "+l[1];t.textContent=l[0];c4.appendChild(t);
    const c5=document.createElement("td");c5.textContent=x.ip||"-";
    [c1,c2,c3,c4,c5].forEach(c=>tr.appendChild(c));rows.appendChild(tr)}
}
function exportCsv(){
  const q=v=>'"'+String(v==null?"":v).replace(/"/g,'""')+'"';
  const lines=["time,user,result,ip,photo_id"].concat(pick().map(x=>[x.time,x.user,(LAB[x.event]||[x.event])[0],x.ip,x.photo].map(q).join(",")));
  const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([lines.join("\n")],{type:"text/csv"}));a.download="sentinel_login_registry.csv";a.click()}
async function load(){
  try{const r=await fetch("/api/login/registry",{cache:"no-store"});const j=await r.json();
    if(!j.ok){top.location.href="/";return}all=j.entries||[];draw()}
  catch(e){rows.textContent="";const tr=document.createElement("tr"),td=document.createElement("td");td.colSpan=5;td.className="empty";td.textContent="Cannot reach Sentinel.";tr.appendChild(td);rows.appendChild(tr)}}
load();setInterval(load,10000);
</script></body></html>"""


# ---------- /api/login/... routes ----------

def _check_new_password(password, confirm):
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if password != confirm:
        return "Passwords do not match."
    return None


def _handle(handler, method, path, payload):
    if path == "/api/login/status" and method == "GET":
        return _json(handler, {
            "configured": _configured(),
            "authenticated": authed(handler),
            "face_enrolled": bool(_enrolled(_load())),
            "locked_for": _locked_for(),
        })

    # ----- login registry + captured photos (login required) -----
    if path == "/api/login/registry" and method == "GET":
        if not authed(handler):
            return _json(handler, {"ok": False, "loginRequired": True, "message": "Please log in first."}, 401)
        return _json(handler, {"ok": True, "entries": list(reversed(_load_log()))})   # newest first

    if path == "/api/login/photo" and method == "GET":
        if not authed(handler):
            return _json(handler, {"ok": False, "loginRequired": True, "message": "Please log in first."}, 401)
        pid = (parse_qs(urlparse(handler.path).query).get("id") or [""])[0]
        if not PHOTO_ID_RE.fullmatch(pid):
            return _json(handler, {"ok": False, "message": "Bad photo id."}, 400)
        found = _find_photo(pid)
        try:
            with open(found, "rb") as f:
                data = f.read()
        except (OSError, TypeError):
            return _json(handler, {"ok": False, "message": "Photo not found."}, 404)
        return _serve_bytes(handler, data, "image/jpeg", cache="private, max-age=86400")

    if method != "POST":
        return _json(handler, {"ok": False, "message": "Unknown API route"}, 404)

    if path == "/api/login/setup":
        with _lock:
            if _configured():
                return _json(handler, {"ok": False, "message": "Login is already set up."}, 409)
            username = str(payload.get("username", "")).strip()
            password = str(payload.get("password", ""))
            if not re.fullmatch(r"[A-Za-z0-9_.@-]{3,40}", username):
                return _json(handler, {"ok": False, "message": "Username must be 3-40 characters (letters, numbers, . _ - @)."}, 400)
            problem = _check_new_password(password, str(payload.get("confirm", "")))
            if problem:
                return _json(handler, {"ok": False, "message": problem}, 400)
            record, code = _make_record(username, password)
            if not _save(record):
                return _json(handler, {"ok": False, "message": "Could not save the login file (check folder permissions)."}, 500)
        # No session yet: the face registration is compulsory, the session is given only after it.
        return _json(handler, {"ok": True, "recovery_code": code, "face": "enroll", "message": "Login created."},
                     cookie=_set_cookie(_pending_new(username), PENDING_COOKIE))

    if path == "/api/login/login":
        wait = _locked_for()
        if wait:
            return _json(handler, {"ok": False, "message": "Too many failed attempts.", "retry_after": wait}, 429)
        data = _load()
        if not _configured(data):
            return _json(handler, {"ok": False, "message": "Login is not set up yet. Reload the page."}, 409)
        typed = str(payload.get("username", "")).strip()
        password = str(payload.get("password", ""))
        pw_ok = hmac.compare_digest(_hash(password, data["salt"]), data["password_hash"])
        user_ok = hmac.compare_digest(typed.lower().encode("utf-8"), str(data["username"]).lower().encode("utf-8"))
        if pw_ok and user_ok:
            _register_ok()
            # Password is right, but the face step is ALWAYS required:
            #   face registered -> "verify" (must match + blink)
            #   no face yet     -> "enroll" (register the face once + blink, cannot be skipped)
            mode = "verify" if _enrolled(data) else "enroll"
            msg = "Password accepted. Face check required." if mode == "verify" \
                else "Password accepted. Face registration required."
            return _json(handler, {"ok": True, "face": mode, "message": msg},
                         cookie=_set_cookie(_pending_new(data["username"]), PENDING_COOKIE))
        _log(handler, "password_failed", typed)
        seconds, left = _register_fail()
        return _json(handler, {"ok": False, "message": "Incorrect username or password",
                               "retry_after": seconds, "attempts_left": left}, 401)

    if path == "/api/login/reset":
        wait = _locked_for()
        if wait:
            return _json(handler, {"ok": False, "message": "Too many failed attempts.", "retry_after": wait}, 429)
        data = _load()
        if not _configured(data):
            return _json(handler, {"ok": False, "message": "Login is not set up yet. Reload the page."}, 409)
        new_password = str(payload.get("new_password", ""))
        problem = _check_new_password(new_password, str(payload.get("confirm", "")))
        if problem:
            return _json(handler, {"ok": False, "message": problem}, 400)
        code = _norm_code(payload.get("recovery_code"))
        stored = data.get("recovery_hash")
        code_ok = bool(code and stored) and hmac.compare_digest(_hash(code, data.get("recovery_salt", "")), stored)
        if not code_ok:
            seconds, left = _register_fail()
            return _json(handler, {"ok": False, "message": "Recovery code is incorrect",
                                   "retry_after": seconds, "attempts_left": left}, 401)
        record, new_code = _make_record(data["username"], new_password)   # the saved face is cleared here
        if not _save(record):
            return _json(handler, {"ok": False, "message": "Could not save the new password."}, 500)
        _register_ok()
        _log(handler, "reset", data["username"])
        with _lock:
            _sessions.clear()
        return _json(handler, {"ok": True, "recovery_code": new_code, "message": "Password changed."},
                     cookie=_clear_cookie())

    if path == "/api/login/face-enroll":
        # Only right after a correct password, and only while NO face is registered yet.
        info = _pending_info(handler)
        if info is None:
            return _json(handler, {"ok": False, "expired": True, "message": "Password step expired. Log in again."}, 401)
        vecs = _clean_descriptors(payload.get("descriptors"), 3, 6)
        if vecs is None:
            return _json(handler, {"ok": False, "message": "Invalid face data."}, 400)
        if any(_dist(a, b) > ENROLL_CONSISTENCY for i, a in enumerate(vecs) for b in vecs[i + 1:]):
            return _json(handler, {"ok": False, "message": "Face samples were not clear or not the same face. Try again."}, 400)
        with _lock:
            data = _load()
            if not _configured(data):
                return _json(handler, {"ok": False, "message": "Login is not set up yet."}, 409)
            if _enrolled(data):
                return _json(handler, {"ok": False, "message": "A face is already registered. Log in again."}, 409)
            data["faces"] = vecs
            data.pop("face", None)
            if not _save(data):
                return _json(handler, {"ok": False, "message": "Could not save the face data."}, 500)
        _log(handler, "enrolled", info["user"], _save_photo(payload.get("photo")))
        _register_ok()
        _pending_end(handler)
        return _json(handler, {"ok": True, "message": "Face registered."},
                     cookie=[_set_cookie(_session_new())] + _clear_cookie()[1:])

    if path == "/api/login/face-verify":
        wait = _locked_for()
        if wait:
            return _json(handler, {"ok": False, "message": "Too many failed attempts.", "retry_after": wait}, 429)
        info = _pending_info(handler)
        if info is None:
            return _json(handler, {"ok": False, "expired": True, "message": "Password step expired. Log in again."}, 401)
        enrolled = _enrolled(_load())
        vecs = _clean_descriptors(payload.get("descriptors"), 3, 6)
        if not enrolled or vecs is None:
            return _json(handler, {"ok": False, "message": "Invalid face data."}, 400)
        photo = _save_photo(payload.get("photo"))
        if _face_matches(enrolled, vecs):
            _log(handler, "success", info["user"], photo)
            _register_ok()
            _pending_end(handler)
            return _json(handler, {"ok": True, "message": "Face matched."},
                         cookie=[_set_cookie(_session_new())] + _clear_cookie()[1:])
        _log(handler, "face_failed", info["user"], photo)
        seconds, left = _register_fail()
        return _json(handler, {"ok": False, "message": "Face did not match",
                               "retry_after": seconds, "attempts_left": left}, 401)

    if path == "/api/login/face-fail":
        # The camera step failed (no blink / no clear face). The photo taken at that moment is still logged.
        info = _pending_info(handler)
        if info is None:
            return _json(handler, {"ok": False, "expired": True, "message": "Password step expired. Log in again."}, 401)
        photo = _save_photo(payload.get("photo"))
        if photo:
            _log(handler, "face_failed", info["user"], photo)
        return _json(handler, {"ok": True})

    if path == "/api/login/logout":
        token = _token_from(handler)
        with _lock:
            _sessions.pop(token, None)
        return _json(handler, {"ok": True, "message": "Logged out."}, cookie=_clear_cookie())

    return _json(handler, {"ok": False, "message": "Unknown API route"}, 404)


# ---------- the gate (called first by do_GET / do_POST) ----------

def gate(handler, method, payload=None):
    """Return True when the request was fully answered here (the caller must
    stop). Return False to let the normal Sentinel code handle it."""
    path = urlparse(handler.path).path

    if method == "GET" and path in DASHBOARD_PATHS:
        if authed(handler):
            if INJECT_REGISTRY_TAB and _serve_dashboard_with_tab(handler):
                return True
            return False
        _serve_login_page(handler)
        return True

    if method == "GET" and path in REGISTRY_PATHS:
        if authed(handler):
            _serve_bytes(handler, REGISTRY_HTML.encode("utf-8"), "text/html; charset=utf-8")
        else:
            _serve_login_page(handler)
        return True

    if path.startswith("/api/login/"):
        _handle(handler, method, path, payload if isinstance(payload, dict) else {})
        return True

    if path.startswith("/api/") and not authed(handler):
        _json(handler, {"ok": False, "loginRequired": True, "message": "Please log in first."}, 401)
        return True

    return False