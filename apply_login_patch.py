"""
Adds the Sentinel login page to your project. Run it ONCE from the Sentinel folder:

    python apply_login_patch.py

It edits only 2 files (a .bak backup of each is made first):
  - file_monitor.py        : 3 small inserts (import, ignore-list, login gate)
  - sentinel_dashboard.html: a "Log out" button + redirect to login when the session ends
Nothing else changes. Running it again is safe (already-patched files are skipped).
To undo: copy the .bak files back over the originals.
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MARK_PY = "sentinel_login_auth"
MARK_HTML = "appLogout"


def read(path):
    with open(path, "r", encoding="utf-8", newline="") as f:
        return f.read()


def write(path, text):
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def patch(path, marker, edits):
    """edits = [(anchor, replacement)] written with \\n; converted to the file's own line endings."""
    if not os.path.isfile(path):
        print(f"  ! {os.path.basename(path)} not found in this folder - skipped")
        return False
    text = read(path)
    if marker in text:
        print(f"  = {os.path.basename(path)} is already patched - skipped")
        return True
    nl = "\r\n" if "\r\n" in text else "\n"
    for anchor, new in edits:
        a, n = anchor.replace("\n", nl), new.replace("\n", nl)
        if text.count(a) != 1:
            print(f"  ! {os.path.basename(path)}: could not find the exact place to edit:\n      {anchor.strip()[:70]!r}")
            print("    The file differs from the version this patch was made for. NOTHING was changed in it.")
            return False
        text = text.replace(a, n)
    shutil.copy2(path, path + ".bak")
    write(path, text)
    print(f"  + {os.path.basename(path)} patched (backup: {os.path.basename(path)}.bak)")
    return True


PY_EDITS = [
    # 1) import the login gate
    ("from urllib.parse import urlparse, parse_qs, urlencode\n",
     "from urllib.parse import urlparse, parse_qs, urlencode\n"
     "import sentinel_login_auth  # login page in front of the dashboard\n"),
    # 2) Sentinel's own login files are never monitored
    ('        os.path.join(BASE_FOLDER, "sentinel_dashboard.html"),\n',
     '        os.path.join(BASE_FOLDER, "sentinel_dashboard.html"),\n'
     '        os.path.join(BASE_FOLDER, "sentinel_login.html"),\n'
     '        os.path.join(BASE_FOLDER, "sentinel_login.json"),\n'
     '        os.path.join(BASE_FOLDER, "sentinel_login_auth.py"),\n'),
    # 3a) GET gate
    ("    def do_GET(self):\n        path = urlparse(self.path).path\n",
     "    def do_GET(self):\n"
     '        if sentinel_login_auth.gate(self, "GET"):\n'
     "            return\n"
     "        path = urlparse(self.path).path\n"),
    # 3b) POST gate (after the body was parsed)
    ("        global WATCH_SCRIPT_FILE, WINDOWS_POPUP_ENABLED, QUARANTINE_ON_EXTENSION_MISMATCH\n",
     "        global WATCH_SCRIPT_FILE, WINDOWS_POPUP_ENABLED, QUARANTINE_ON_EXTENSION_MISMATCH\n\n"
     '        if sentinel_login_auth.gate(self, "POST", payload):\n'
     "            return\n"),
]

HTML_EDITS = [
    # Log out button in the header
    ('<span id="pc"></span></div></header>',
     '<span id="pc"></span><button class="btn s" data-a="appLogout">Log out</button></div></header>'),
    # when the login session ends, go back to the login page
    ("const j=await r.json();",
     'const j=await r.json();if(j&&j.loginRequired){location.href="/";return j}'),
    # logout action (also re-locks Evidence)
    ("const act={\n",
     'const act={\nappLogout:async()=>{try{await api("/auth/lock",{})}catch(e){}'
     'try{await fetch("/api/login/logout",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"})}catch(e){}'
     'location.href="/"},\n'),
]


def main():
    print("Sentinel login patch")
    needed = ["sentinel_login_auth.py", "sentinel_login.html"]
    missing = [n for n in needed if not os.path.isfile(os.path.join(HERE, n))]
    if missing:
        print("  ! Copy these into the SAME folder first:", ", ".join(missing))
        return 1
    ok1 = patch(os.path.join(HERE, "file_monitor.py"), MARK_PY, PY_EDITS)
    ok2 = patch(os.path.join(HERE, "sentinel_dashboard.html"), MARK_HTML, HTML_EDITS)
    if ok1 and ok2:
        print("\nDone. Close the old Sentinel window and run file_monitor.py again.")
        print("The first visit shows 'CREATE ACCESS' (choose username + password, save the recovery code).")
        return 0
    print("\nSome files were NOT patched (see above).")
    return 1


if __name__ == "__main__":
    sys.exit(main())