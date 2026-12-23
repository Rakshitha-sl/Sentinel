from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from winotify import Notification, audio
from datetime import datetime, timedelta
import socket
import getpass
import os
import json
import time
import shutil
import threading
import hashlib
import hmac
import difflib
import smtplib
import ssl
import ctypes
import re
import secrets
import stat
import base64
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.header import Header
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, urlencode
import sentinel_login_auth  # login page in front of the dashboard


# ==========================================================
# SYSTEM INFORMATION
# ==========================================================

PC_NAME = socket.gethostname()
USERNAME = getpass.getuser()


def get_local_ip():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except Exception:
        return "Unavailable"


LOCAL_IP = get_local_ip()


# ==========================================================
# PATHS
# ==========================================================

BASE_FOLDER = os.path.dirname(os.path.abspath(__file__))

PROTECTED_FOLDER = os.path.join(BASE_FOLDER, "protectedfiles")

# Add more folders here (or from the dashboard) to monitor several at once.
# Do NOT watch all of C:\ - system/browser/temp files change constantly.
WATCHED_FOLDERS = [
    PROTECTED_FOLDER
]

QUARANTINE_FOLDER = os.path.join(BASE_FOLDER, "quarantine")
SNAPSHOT_FOLDER = os.path.join(BASE_FOLDER, "snapshots")
LOG_FILE = os.path.join(BASE_FOLDER, "activity_log.txt")
REGISTRY_FILE = os.path.join(BASE_FOLDER, "file_registry.json")
EVIDENCE_CHAIN_FILE = os.path.join(BASE_FOLDER, "evidence_chain.log")
SETTINGS_FILE = os.path.join(BASE_FOLDER, "sentinel_settings.json")
EVIDENCE_RECORDS_FILE = os.path.join(BASE_FOLDER, "evidence_records.log")
AUTH_FILE = os.path.join(BASE_FOLDER, "sentinel_auth.json")
EMAIL_SECRET_FILE = os.path.join(BASE_FOLDER, "sentinel_email_secret.json")
VAULT_FOLDER = os.path.join(BASE_FOLDER, "evidence_vault")
IMPORTANT_FILE = os.path.join(BASE_FOLDER, "important_files.json")
VAULT_KEY_FILE = os.path.join(BASE_FOLDER, "sentinel_vault.key")
OTP_EXPIRY_SECONDS = 60
OTP_MAX_ATTEMPTS = 5                # wrong OTP guesses allowed before the OTP is cancelled
EVIDENCE_SESSION_SECONDS = 600      # Evidence stays unlocked this long after the last use
VAULT_MAX_BYTES = 25 * 1024 * 1024  # biggest file that can be protected (25 MB)
_auth_lock = threading.RLock()
_pending_otp = {"code": None, "expires": 0.0, "attempts": 0}
_sessions = {}   # unlock token -> expiry time

# Manifests: remember where a quarantined file / snapshot originally lived,
# so the dashboard's Restore buttons know where to put it back.
QUARANTINE_MANIFEST_FILE = os.path.join(BASE_FOLDER, "quarantine_manifest.json")
SNAPSHOT_MANIFEST_FILE = os.path.join(BASE_FOLDER, "snapshot_manifest.json")
_manifest_lock = threading.RLock()

os.makedirs(PROTECTED_FOLDER, exist_ok=True)
os.makedirs(QUARANTINE_FOLDER, exist_ok=True)
os.makedirs(SNAPSHOT_FOLDER, exist_ok=True)
os.makedirs(VAULT_FOLDER, exist_ok=True)


# ==========================================================
# SENTINEL'S OWN FILES (never monitored)
# ==========================================================
# If a watched folder contains Sentinel's own folder, the monitor would
# otherwise react to its own snapshots, quarantine files, manifests and logs
# (a feedback loop that creates fake alerts). Everything below is ignored.

INTERNAL_FILES = {
    os.path.normcase(os.path.abspath(p)) for p in (
        LOG_FILE, REGISTRY_FILE, EVIDENCE_CHAIN_FILE, SETTINGS_FILE,
        EVIDENCE_RECORDS_FILE, AUTH_FILE, EMAIL_SECRET_FILE,
        QUARANTINE_MANIFEST_FILE, SNAPSHOT_MANIFEST_FILE, IMPORTANT_FILE,
        VAULT_KEY_FILE,
        os.path.abspath(__file__),
        os.path.join(BASE_FOLDER, "sentinel_dashboard.html"),
        os.path.join(BASE_FOLDER, "sentinel_login.html"),
        os.path.join(BASE_FOLDER, "sentinel_login.json"),
        os.path.join(BASE_FOLDER, "sentinel_login_auth.py"),
    )
}

INTERNAL_FOLDERS = [
    os.path.normcase(os.path.abspath(p))
    for p in (QUARANTINE_FOLDER, SNAPSHOT_FOLDER, VAULT_FOLDER)
]

# Harmless system/Office helper files that would otherwise show up as
# "hidden file" alerts.
IGNORED_FILE_NAMES = {"desktop.ini", "thumbs.db"}


def is_internal_path(path):
    """True for Sentinel's own files and harmless system helper files."""
    try:
        p = os.path.normcase(os.path.abspath(str(path)))
    except Exception:
        return False

    if p.endswith(".tmp"):
        p = p[:-4]

    name = os.path.basename(p)

    if name in IGNORED_FILE_NAMES or name.startswith("~$"):
        return True

    if p in INTERNAL_FILES or "__pycache__" in p:
        return True

    return any(p == f or p.startswith(f + os.sep) for f in INTERNAL_FOLDERS)


# ==========================================================
# QUARANTINE CONFIGURATION
# ==========================================================

WINDOWS_POPUP_ENABLED = True
QUARANTINE_ENABLED = True

# Which threat findings trigger an automatic quarantine.
QUARANTINE_ON_THREAT_TYPES = {
    "MALWARE TEST SIGNATURE"
}

# Quarantine when a file's extension was silently swapped.
QUARANTINE_ON_EXTENSION_MISMATCH = False


def _load_json_map(path):
    """Read a small JSON object file, returning {} if missing/corrupt."""
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_json_map(path, data):
    """Write a small JSON object file atomically (write .tmp, then replace)."""
    temp_file = path + ".tmp"
    try:
        with open(temp_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_file, path)
        return True
    except OSError:
        try:
            if os.path.exists(temp_file):
                os.remove(temp_file)
        except OSError:
            pass
        return False


def quarantine_file(file_path):
    """Move a file into quarantine (timestamp-prefixed). Returns new path or None."""

    if not QUARANTINE_ENABLED:
        return None

    try:
        if not os.path.isfile(file_path):
            return None

        filename = os.path.basename(file_path)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        quarantine_name = f"{timestamp}_{filename}"
        quarantine_path = os.path.join(QUARANTINE_FOLDER, quarantine_name)

        # The move generates a DELETED echo in the watched folder - ignore it.
        _suppress_events(file_path, 5)

        shutil.move(file_path, quarantine_path)

        with _manifest_lock:
            manifest = _load_json_map(QUARANTINE_MANIFEST_FILE)
            manifest[quarantine_name] = file_path
            _save_json_map(QUARANTINE_MANIFEST_FILE, manifest)

        return quarantine_path

    except Exception as error:
        print(f"Quarantine error: {error}")
        return None


# ==========================================================
# EMAIL ALERT CONFIGURATION
# ==========================================================
# The sender email, receiver emails and SMTP server are NOT written in this
# file. Change them from the dashboard: Settings -> Email Account Settings.
# They are saved in sentinel_settings.json.
#
# The Gmail APP PASSWORD is saved encrypted with Windows (DPAPI) in
# sentinel_email_secret.json. Only YOUR Windows user account on THIS computer
# can decrypt it. No extra install is needed. (If the "keyring" package is
# installed it is also used as a backup, and the MONITOR_EMAIL_PASSWORD
# environment variable still works.)

EMAIL_ENABLED = True

SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 465  # 465 = SSL, 587 = STARTTLS (the other one is tried automatically)

SENDER_EMAIL = os.environ.get("MONITOR_EMAIL_SENDER", "").strip().lower()
RECEIVER_EMAILS = []

KEYRING_SERVICE = "Sentinel"
try:
    import keyring  # optional: pip install keyring
except ImportError:
    keyring = None

# ---- When should an email be sent? ----
# SUSPICIOUS status (extension swapped, malware test signature, hidden file...)
EMAIL_TRIGGER_STATUSES = {"SUSPICIOUS"}
# A real edit (file content hash changed). Just opening/touching never emails.
EMAIL_ON_EDIT = True
# A monitored file was deleted.
EMAIL_ON_DELETE = True

# ---- Protection for the sender Gmail account ----
# Too many emails in a short time makes Gmail drop the connection
# ("Connection unexpectedly closed"). These limits prevent that.
EMAIL_COOLDOWN_SECONDS = 60        # same file / same alert type: at most 1 email per window
EMAIL_MAX_PER_HOUR = 30            # all alerts together
EMAIL_FAIL_BACKOFF_SECONDS = 60    # after a failed send, wait before trying again

_last_email_sent = {}     # cooldown key -> datetime of last email
_email_times = []         # monotonic times of emails sent in the last hour
_email_block_until = 0.0  # monotonic time until which sending is paused
_email_lock = threading.Lock()
_secret_lock = threading.RLock()

# Debounce: wait for a file to go quiet for DEBOUNCE_SECONDS so only the
# FINAL, settled version gets scanned/hashed/diffed/alerted.
DEBOUNCE_SECONDS = 2

_pending_timers = {}      # file_path -> threading.Timer
_pending_event_type = {}  # file_path -> first event_type seen in this burst
_debounce_lock = threading.Lock()


def _is_email(value):
    return bool(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", str(value or "").strip()))


def _clean_emails(value):
    """Accepts 'a@x.com, b@y.com' or a list. Returns unique, valid emails."""
    if isinstance(value, str):
        value = re.split(r"[,;\s]+", value)
    result = []
    for item in value or []:
        item = str(item).strip().lower()
        if _is_email(item) and item not in result:
            result.append(item)
    return result


def _clean_password(value):
    """Remove ALL spaces (also invisible ones copied from Google's page)."""
    return re.sub(r"\s+", "", str(value or ""))


# ---------- Windows DPAPI (encrypts the app password for this user) ----------

class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32),
                ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(data):
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DataBlob()
    if not ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(blob_in), "Sentinel", None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("Windows could not encrypt the password")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(data):
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DataBlob()
    if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("Windows could not decrypt the password")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def _secure_storage_available():
    return os.name == "nt" or keyring is not None


def get_sender_password(email=None):
    """App password: Windows-encrypted file first, then keyring, then the
    MONITOR_EMAIL_PASSWORD environment variable."""
    email = str(email or SENDER_EMAIL or "").strip().lower()

    if email:
        try:
            with _secret_lock:
                stored = _load_json_map(EMAIL_SECRET_FILE).get(email)
            if stored:
                plain = _dpapi_unprotect(base64.b64decode(stored)).decode("utf-8")
                plain = _clean_password(plain)
                if plain:
                    return plain
        except Exception:
            pass

        if keyring is not None:
            try:
                saved = keyring.get_password(KEYRING_SERVICE, email)
                if saved:
                    return _clean_password(saved)
            except Exception:
                pass

    return _clean_password(os.environ.get("MONITOR_EMAIL_PASSWORD", ""))


def set_sender_password(email, password):
    email = str(email or "").strip().lower()
    password = _clean_password(password)

    if not email or not password:
        return False, "Sender email and app password are both required"

    saved = False
    problems = []

    try:
        encrypted = base64.b64encode(_dpapi_protect(password.encode("utf-8"))).decode("ascii")
        with _secret_lock:
            data = _load_json_map(EMAIL_SECRET_FILE)
            data[email] = encrypted
            if _save_json_map(EMAIL_SECRET_FILE, data):
                saved = True
            else:
                problems.append("could not write sentinel_email_secret.json")
    except Exception as error:
        problems.append(str(error))

    if keyring is not None:
        try:
            keyring.set_password(KEYRING_SERVICE, email, password)
            saved = True
        except Exception as error:
            problems.append(f"keyring: {error}")

    if saved:
        return True, "Saved"

    return False, "Could not store the password securely: " + "; ".join(problems)


# ---------- Friendly error messages ----------

def explain_email_error(error):
    """Plain-words reason + what to do. Never contains ' | ' or new lines."""

    if isinstance(error, RuntimeError):
        text = str(error)

    elif isinstance(error, smtplib.SMTPAuthenticationError):
        text = ("Gmail rejected the login. Use a 16-letter App Password (not your normal "
                "Gmail password; 2-Step Verification must be ON) and check the sender email.")

    elif isinstance(error, smtplib.SMTPRecipientsRefused):
        text = "The receiver email address was rejected. Check it for typing mistakes."

    elif isinstance(error, smtplib.SMTPSenderRefused):
        text = "The sender email address was rejected by the mail server."

    elif isinstance(error, UnicodeEncodeError):
        text = "The app password contains a strange character. Copy it again and paste it without spaces."

    elif isinstance(error, (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError)):
        text = ("The mail server closed the connection. Usually a temporary Gmail limit "
                "(wait 10-30 minutes), antivirus email scanning, or a blocked network.")

    elif isinstance(error, (socket.timeout, TimeoutError)):
        text = "Connection timed out. Firewall/antivirus/network is blocking email, or the internet is slow."

    elif isinstance(error, socket.gaierror):
        text = "Cannot find the mail server. Check your internet connection."

    elif isinstance(error, ssl.SSLError):
        text = "Secure connection failed. Turn off antivirus 'email/SSL scanning' and try again."

    elif isinstance(error, ConnectionRefusedError):
        text = "Connection refused. The email port is blocked on this network."

    else:
        text = str(error)

    text = re.sub(r"\s+", " ", f"{text} [{type(error).__name__}]").replace("|", "/")
    return text.strip()


# ---------- Sending ----------

def _smtp_send_once(port, message_text, recipients, password):
    context = ssl.create_default_context()

    if port == 465:
        with smtplib.SMTP_SSL(SMTP_SERVER, port, context=context, timeout=20) as server:
            server.login(SENDER_EMAIL, password)
            server.sendmail(SENDER_EMAIL, recipients, message_text)
    else:
        with smtplib.SMTP(SMTP_SERVER, port, timeout=20) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(SENDER_EMAIL, password)
            server.sendmail(SENDER_EMAIL, recipients, message_text)


# These errors will not be fixed by trying another port.
_NO_PORT_RETRY = (
    smtplib.SMTPAuthenticationError,
    smtplib.SMTPRecipientsRefused,
    smtplib.SMTPSenderRefused,
    UnicodeEncodeError,
)


def _smtp_send(subject, body, recipients):
    """Send one email. Returns the port that worked. Raises an error if it
    fails, so the caller (and the dashboard's Test button) can show why.
    If the saved port fails to connect, the other common port is tried too."""
    global SMTP_PORT

    password = get_sender_password()

    if not SENDER_EMAIL:
        raise RuntimeError("Sender email is not set. Open Dashboard -> Settings -> Email Account Settings.")
    if not password:
        raise RuntimeError("Sender app password is not saved. Type it in Dashboard -> Settings -> Email Account Settings and click Save.")
    if not recipients:
        raise RuntimeError("No receiver email is set. Open Dashboard -> Settings -> Email Account Settings.")

    message = MIMEMultipart()
    message["From"] = SENDER_EMAIL
    message["To"] = ", ".join(recipients)
    message["Subject"] = Header(subject, "utf-8")
    message.attach(MIMEText(body, "plain", "utf-8"))
    message_text = message.as_string()

    ports = [SMTP_PORT] + [p for p in (465, 587) if p != SMTP_PORT]
    last_error = None

    for port in ports:
        try:
            _smtp_send_once(port, message_text, recipients, password)
        except _NO_PORT_RETRY:
            raise
        except Exception as error:
            last_error = error
            continue

        if port != SMTP_PORT:
            # Remember the port that works so next time it is tried first.
            SMTP_PORT = port
            try:
                _save_persisted_settings()
            except Exception:
                pass
        return port

    raise last_error


def write_email_log(subject, file_path, result):

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Keep the log line parseable: one line, no ' | ' inside values.
    clean = lambda v: re.sub(r"\s+", " ", str(v)).replace(" | ", " / ")

    entry = (
        f"[{timestamp}] EMAIL_ALERT | "
        f"RESULT={clean(result)} | "
        f"SUBJECT={clean(subject)} | "
        f"FILE={clean(file_path)}\n"
    )

    try:
        _append_activity_line(entry)
    except Exception as error:
        print(f"Log error: {error}")


def _email_worker(subject, body, file_path, key, recipients):
    """Runs in the background so a slow mail server never freezes monitoring."""
    global _email_block_until

    try:
        _smtp_send(subject, body, recipients)
        write_email_log(subject, file_path, "SENT")

    except Exception as error:
        reason = explain_email_error(error)

        with _email_lock:
            if key is not None:
                _last_email_sent.pop(key, None)   # a failed email must not start a cooldown
            _email_block_until = time.monotonic() + EMAIL_FAIL_BACKOFF_SECONDS

        print(f"Email alert error: {reason}")
        write_email_log(subject, file_path, f"FAILED: {reason}")


def send_email_alert(subject, body, file_path=None, cooldown_key=None):
    """Queue one alert email (sent in the background).
    cooldown_key: alerts with the same key are limited to one per cooldown."""
    global _email_block_until

    if not EMAIL_ENABLED:
        return

    if not (SENDER_EMAIL and RECEIVER_EMAILS and get_sender_password()):
        print("Email not sent: set the sender, app password and receivers in Dashboard -> Settings -> Email Account Settings.")
        return

    key = cooldown_key if cooldown_key is not None else file_path
    now = datetime.now()
    mono = time.monotonic()

    with _email_lock:

        if mono < _email_block_until:
            print("Email skipped: waiting a short time after a failed send.")
            return

        if key is not None:
            last = _last_email_sent.get(key)
            if last is not None and (now - last).total_seconds() < EMAIL_COOLDOWN_SECONDS:
                print("Email skipped: same alert was emailed a moment ago (cooldown).")
                return

        _email_times[:] = [t for t in _email_times if t > mono - 3600]

        if len(_email_times) >= EMAIL_MAX_PER_HOUR:
            print("Email skipped: hourly email limit reached (protects the Gmail account).")
            return

        if key is not None:
            _last_email_sent[key] = now
        _email_times.append(mono)

    threading.Thread(
        target=_email_worker,
        args=(subject, body, file_path, key, list(RECEIVER_EMAILS)),
        name="EmailSender",
        daemon=True,
    ).start()


# ==========================================================
# TEMPORARY / SUSPICIOUS FILE EXTENSIONS
# ==========================================================

TEMP_EXTENSIONS = {
    ".tmp", ".temp", ".asd", ".wbk", ".bak",
    ".crdownload", ".part", ".partial"
}

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".drv", ".ocx",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh",
    ".scr", ".msi", ".msp", ".mst",
    ".com", ".cpl", ".hta", ".jar",
    ".lnk", ".url",
    ".reg", ".inf",
    ".sh", ".py", ".pyw",
    ".php", ".asp", ".aspx", ".jsp",
    ".docm", ".xlsm", ".pptm", ".dotm", ".xlam"
}


# ==========================================================
# LOAD REGISTRY
# ==========================================================

def load_registry():

    if not os.path.exists(REGISTRY_FILE):
        return {}

    try:
        with open(REGISTRY_FILE, "r", encoding="utf-8") as file:
            data = json.load(file)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


file_registry = load_registry()


# ==========================================================
# TAMPER DETECTION SUPPORT
# ==========================================================
# - activity_log.txt and evidence_chain.log are APPEND-ONLY. We remember how
#   many bytes we wrote and their hash; new lines added after that are normal.
#   Only edits/removal of EXISTING content, or deleting the file, is tampering.
# - file_registry.json is fully rewritten by the monitor, so it is compared
#   against the hash of our own last write.

_self_write_signature = {"registry": None}
_self_write_lock = threading.RLock()
_self_write_grace_until = {"registry": 0.0}

SELF_WRITE_GRACE_SECONDS = 15.0
TAMPER_CHECK_RETRIES = 30
TAMPER_CHECK_INTERVAL_SECONDS = 0.5

_append_baseline = {"log": (0, None), "evidence": (0, None)}

# Paths whose events must be ignored for a short while (our own restore/quarantine).
_suppress_until = {}


def _read_bytes(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def _set_append_baseline(key, path):
    data = _read_bytes(path)
    _append_baseline[key] = (
        (len(data), hashlib.sha256(data).hexdigest()) if data is not None else (0, None)
    )


def _append_only_intact(key, path):
    """True if everything we wrote before is unchanged (appended lines are fine)."""
    size, digest = _append_baseline.get(key, (0, None))
    data = _read_bytes(path)
    if data is None:
        return False
    if digest is None:
        return True
    return len(data) >= size and hashlib.sha256(data[:size]).hexdigest() == digest


def _suppress_events(path, seconds=8):
    _suppress_until[os.path.normcase(os.path.abspath(path))] = time.monotonic() + seconds


def _is_suppressed(path):
    return time.monotonic() < _suppress_until.get(os.path.normcase(os.path.abspath(path)), 0.0)


# ==========================================================
# EVIDENCE COLLECTOR (tamper-evident hash chain)
# ==========================================================
# Each entry's hash depends on the previous hash AND the log line itself.
# Editing/deleting/reordering any past log line breaks the chain from there on.

EVIDENCE_CHAIN_ENABLED = True

# Change this to your own secret.
EVIDENCE_CHAIN_SALT = "change-this-to-your-own-secret-CHANGE-ME"

GENESIS_HASH = "GENESIS"


def _load_last_chain_hash():

    if not os.path.exists(EVIDENCE_CHAIN_FILE):
        return GENESIS_HASH

    try:
        with open(EVIDENCE_CHAIN_FILE, "r", encoding="utf-8") as f:
            lines = [line.strip() for line in f if line.strip()]
        return lines[-1] if lines else GENESIS_HASH
    except Exception:
        return GENESIS_HASH


_chain_state = {"last_hash": _load_last_chain_hash()}


def append_to_evidence_chain(log_line_text):
    if not EVIDENCE_CHAIN_ENABLED:
        return

    try:
        with _self_write_lock:
            combined = (
                _chain_state["last_hash"] + EVIDENCE_CHAIN_SALT + log_line_text
            ).encode("utf-8")

            new_hash = hashlib.sha256(combined).hexdigest()

            with open(EVIDENCE_CHAIN_FILE, "a", encoding="utf-8") as f:
                f.write(new_hash + "\n")
                f.flush()
                os.fsync(f.fileno())

            _chain_state["last_hash"] = new_hash
            _set_append_baseline("evidence", EVIDENCE_CHAIN_FILE)

    except Exception as error:
        print(f"Evidence chain error: {error}")


# ==========================================================
# SAVE REGISTRY
# ==========================================================

def save_registry():
    try:
        with _self_write_lock:
            with open(REGISTRY_FILE, "w", encoding="utf-8") as file:
                json.dump(file_registry, file, indent=4)
                file.flush()
                os.fsync(file.fileno())

            _self_write_signature["registry"] = compute_file_hash(REGISTRY_FILE)
            _self_write_grace_until["registry"] = time.monotonic() + SELF_WRITE_GRACE_SECONDS

    except Exception as error:
        print(f"Registry error: {error}")


def _register_file(file_path, event_type="BASELINE"):
    """Record a file's current state in the registry (no alert, no log)."""
    try:
        st = os.stat(file_path)
    except OSError:
        return
    ext = os.path.splitext(file_path)[1].lower()
    old = file_registry.get(file_path, {})
    file_registry[file_path] = {
        "original_extension": old.get("original_extension", ext),
        "last_extension": ext,
        "last_event": event_type,
        "last_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hash": compute_file_hash(file_path),
        "size": st.st_size,
        "hidden_alerted": old.get("hidden_alerted", False),
        "modified_time": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
    }
    save_registry()


# ==========================================================
# HIDDEN FILE DETECTION
# ==========================================================

FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4


def is_hidden_file(file_path):
    """Return True for Windows Hidden/System files."""
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(file_path)

        if attrs == 0xFFFFFFFF:
            return False

        return bool(attrs & FILE_ATTRIBUTE_HIDDEN or attrs & FILE_ATTRIBUTE_SYSTEM)

    except Exception:
        return os.path.basename(file_path).startswith(".")


# ==========================================================
# MALWARE / SUSPICIOUS FILE CHECK
# ==========================================================

def scan_file(file_path):

    try:
        if not os.path.isfile(file_path):
            return "NONE"

        extension = os.path.splitext(file_path)[1].lower()

        if extension in TEMP_EXTENSIONS:
            return "NONE"

        # Safe EICAR antivirus test signature
        eicar_signature = (
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}"
            b"$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
            b"$H+H*"
        )

        with open(file_path, "rb") as file:
            content = file.read()

        if eicar_signature in content:
            return "MALWARE TEST SIGNATURE"

        if extension in SUSPICIOUS_EXTENSIONS:
            return "SUSPICIOUS FILE TYPE"

        return "NONE"

    except Exception:
        return "NONE"


# ==========================================================
# SHA-256 CONTENT HASHING
# ==========================================================

HASH_CHUNK_SIZE = 65536


def compute_file_hash(file_path):

    try:
        if not os.path.isfile(file_path):
            return None

        sha256 = hashlib.sha256()

        with open(file_path, "rb") as file:
            for chunk in iter(lambda: file.read(HASH_CHUNK_SIZE), b""):
                sha256.update(chunk)

        return sha256.hexdigest()

    except Exception as error:
        print(f"Hashing error: {error}")
        return None


# ==========================================================
# LINE-LEVEL DIFF + SNAPSHOTS
# ==========================================================
# Snapshots are BYTE-EXACT copies of every watched file (any type).
#   <md5>.snapshot              = current baseline (last known version)
#   <md5>_<timestamp>.snapshot  = the version that existed BEFORE an edit
# Snapshots are kept when a file is deleted, so it can be restored.

DIFF_ENABLED = True

DIFF_TEXT_EXTENSIONS = {
    ".txt", ".csv", ".log", ".md", ".json",
    ".ini", ".conf", ".cfg", ".yaml", ".yml",
    ".py", ".js", ".html", ".css", ".xml"
}

MAX_DIFF_FILE_SIZE_BYTES = 5 * 1024 * 1024
MAX_DIFF_LINES_TO_SHOW = 10

MAX_SNAPSHOT_FILE_SIZE_BYTES = 50 * 1024 * 1024
MAX_SNAPSHOT_VERSIONS_PER_FILE = 10


def is_diffable_text_file(file_path):

    extension = os.path.splitext(file_path)[1].lower()

    if extension not in DIFF_TEXT_EXTENSIONS:
        return False

    try:
        if os.path.getsize(file_path) > MAX_DIFF_FILE_SIZE_BYTES:
            return False
    except OSError:
        return False

    return True


def get_snapshot_path(file_path):
    key = os.path.normcase(os.path.abspath(file_path))
    digest = hashlib.md5(key.encode("utf-8")).hexdigest()
    return os.path.join(SNAPSHOT_FOLDER, f"{digest}.snapshot")


def read_lines_safe(file_path):

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read().splitlines()
    except Exception:
        return None


def load_snapshot(file_path):
    p = get_snapshot_path(file_path)
    return read_lines_safe(p) if os.path.exists(p) else None


def _manifest_set(name, original_path):
    with _manifest_lock:
        m = _load_json_map(SNAPSHOT_MANIFEST_FILE)
        m[name] = original_path
        _save_json_map(SNAPSHOT_MANIFEST_FILE, m)


def _prune_snapshot_versions(file_path):
    prefix = os.path.basename(get_snapshot_path(file_path))[:-len(".snapshot")] + "_"
    try:
        versions = sorted(
            n for n in os.listdir(SNAPSHOT_FOLDER)
            if n.startswith(prefix) and n.endswith(".snapshot")
        )
    except OSError:
        return
    for old in versions[:-MAX_SNAPSHOT_VERSIONS_PER_FILE]:
        try:
            os.remove(os.path.join(SNAPSHOT_FOLDER, old))
            with _manifest_lock:
                m = _load_json_map(SNAPSHOT_MANIFEST_FILE)
                if m.pop(old, None) is not None:
                    _save_json_map(SNAPSHOT_MANIFEST_FILE, m)
        except OSError:
            pass


def _purge_snapshots(file_path):
    """Delete every snapshot (baseline + 'before edit' versions) of one file.
    Used when a file moves into the encrypted vault, so no readable copy of
    it is left behind in the snapshots folder."""
    base_name = os.path.basename(get_snapshot_path(file_path))[:-len(".snapshot")]
    removed = []
    try:
        for n in os.listdir(SNAPSHOT_FOLDER):
            if n.endswith(".snapshot") and (n == base_name + ".snapshot" or n.startswith(base_name + "_")):
                try:
                    os.remove(os.path.join(SNAPSHOT_FOLDER, n))
                    removed.append(n)
                except OSError:
                    pass
    except OSError:
        return
    if removed:
        with _manifest_lock:
            m = _load_json_map(SNAPSHOT_MANIFEST_FILE)
            for n in removed:
                m.pop(n, None)
            _save_json_map(SNAPSHOT_MANIFEST_FILE, m)


def save_snapshot(file_path, keep_previous=False):
    """Byte-exact copy of the file. With keep_previous, the old baseline is
    first archived as a timestamped 'before edit' version."""
    try:
        if not os.path.isfile(file_path):
            return
        if os.path.getsize(file_path) > MAX_SNAPSHOT_FILE_SIZE_BYTES:
            return

        base = get_snapshot_path(file_path)

        if keep_previous and os.path.isfile(base):
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            version = base[:-len(".snapshot")] + f"_{stamp}.snapshot"
            shutil.copy2(base, version)
            _manifest_set(os.path.basename(version), file_path)
            _prune_snapshot_versions(file_path)

        shutil.copy2(file_path, base)
        _manifest_set(os.path.basename(base), file_path)

    except Exception as error:
        print(f"Snapshot save error: {error}")


def _truncate(text, max_len=80):

    text = text.strip()

    if len(text) > max_len:
        return text[:max_len] + "..."

    return text


def compute_line_diff(old_lines, new_lines):
    """Short human-readable strings describing what changed."""

    if old_lines is None or new_lines is None:
        return []

    matcher = difflib.SequenceMatcher(None, old_lines, new_lines)

    changes = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():

        if tag == "equal":
            continue

        if tag == "delete":
            for line_no in range(i1, i2):
                changes.append(
                    f"Line {line_no + 1} removed: '{_truncate(old_lines[line_no])}'"
                )

        elif tag == "insert":
            for line_no in range(j1, j2):
                changes.append(
                    f"Line {line_no + 1} added: '{_truncate(new_lines[line_no])}'"
                )

        elif tag == "replace":
            span = max(i2 - i1, j2 - j1)
            for k in range(span):
                old_idx = i1 + k
                new_idx = j1 + k
                if old_idx < i2 and new_idx < j2:
                    changes.append(
                        f"Line {new_idx + 1} changed: "
                        f"'{_truncate(old_lines[old_idx], 50)}' -> "
                        f"'{_truncate(new_lines[new_idx], 50)}'"
                    )
                elif old_idx < i2:
                    changes.append(
                        f"Line {old_idx + 1} removed: '{_truncate(old_lines[old_idx])}'"
                    )
                elif new_idx < j2:
                    changes.append(
                        f"Line {new_idx + 1} added: '{_truncate(new_lines[new_idx])}'"
                    )

    return changes


def get_line_diff_summary(file_path, content_changed):
    """Diff against the previous snapshot (text files), then refresh snapshots.
    On a real edit the previous version is archived as a 'before edit' snapshot."""

    summary = ""

    if content_changed and DIFF_ENABLED and is_diffable_text_file(file_path):

        old_lines = load_snapshot(file_path)
        new_lines = read_lines_safe(file_path)

        if old_lines is not None and new_lines is not None:
            changes = compute_line_diff(old_lines, new_lines)

            if changes:
                shown = changes[:MAX_DIFF_LINES_TO_SHOW]
                summary = " | ".join(shown)

                remaining = len(changes) - len(shown)
                if remaining > 0:
                    summary += f" | ...and {remaining} more change(s)"

    if content_changed or not os.path.exists(get_snapshot_path(file_path)):
        save_snapshot(file_path, keep_previous=content_changed)

    return summary


# ==========================================================
# STARTUP SCANS
# ==========================================================

def scan_existing_hidden_files():
    findings = []

    for folder in WATCHED_FOLDERS:
        if not os.path.isdir(folder):
            continue

        for root, dirs, files in os.walk(folder):
            dirs[:] = [d for d in dirs if d not in {"__pycache__", ".git", "node_modules"}]

            for name in files:
                file_path = os.path.join(root, name)

                if is_internal_path(file_path):
                    continue

                if not os.path.isfile(file_path):
                    continue

                if os.path.splitext(file_path)[1].lower() in TEMP_EXTENSIONS:
                    continue

                if is_hidden_file(file_path):
                    findings.append(file_path)

    return findings


def baseline_existing_files(handler):
    """New files are baselined silently (registry + snapshot). Files changed or
    deleted while the monitor was off are reported."""

    # Drop Sentinel's own files that older versions may have registered.
    for p in list(file_registry):
        if is_internal_path(p):
            del file_registry[p]
    save_registry()

    changed = []

    for folder in WATCHED_FOLDERS:
        if not os.path.isdir(folder):
            continue

        for root, dirs, files in os.walk(folder):
            dirs[:] = [d for d in dirs if d not in {"__pycache__", ".git", "node_modules"}]

            for name in files:
                p = os.path.join(root, name)

                if is_internal_path(p):
                    continue

                if os.path.splitext(p)[1].lower() in TEMP_EXTENSIONS:
                    continue

                known = file_registry.get(p)

                if known is None:
                    _register_file(p)
                    save_snapshot(p)
                elif known.get("hash") != compute_file_hash(p):
                    changed.append(p)

    for p in changed:
        try:
            handler.process_event("MODIFIED", p)
        except Exception as error:
            print(f"Offline change check error: {error}")

    for p in list(file_registry):
        if not os.path.isfile(p):
            ext = os.path.splitext(p)[1].lower()
            write_log(
                "DELETED", p, "AUTHORIZED",
                file_registry[p].get("original_extension", ext), ext, "NONE"
            )
            del file_registry[p]
            save_registry()


# ==========================================================
# PERSISTENT EVIDENCE RECORDS
# ==========================================================

def _ensure_evidence_records():
    """Create an independent evidence copy without overwriting existing records."""
    if os.path.isfile(EVIDENCE_RECORDS_FILE):
        return
    try:
        if os.path.isfile(LOG_FILE):
            with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as src, \
                 open(EVIDENCE_RECORDS_FILE, "w", encoding="utf-8") as dst:
                for line in src:
                    dst.write(line)
                dst.flush()
                os.fsync(dst.fileno())
        else:
            open(EVIDENCE_RECORDS_FILE, "a", encoding="utf-8").close()
    except OSError as error:
        print(f"Evidence archive warning: {error}")


def _append_evidence_record(log_line):
    try:
        with open(EVIDENCE_RECORDS_FILE, "a", encoding="utf-8") as f:
            f.write(log_line)
            f.flush()
            os.fsync(f.fileno())
    except OSError as error:
        print(f"Evidence archive error: {error}")


def _read_evidence_records():
    rows = []
    try:
        _ensure_evidence_records()
        with open(EVIDENCE_RECORDS_FILE, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                row = _dashboard_parse_line(line)
                if row:
                    rows.append(row)
    except OSError as error:
        return [{"kind": "error", "raw": str(error)}]
    return rows


# ==========================================================
# WRITE ACTIVITY LOG
# ==========================================================

def _append_activity_line(entry):
    """The ONLY way anything is written to activity_log.txt:
    log line + evidence copy + hash-chain entry, all under one lock."""
    line = entry if entry.endswith("\n") else entry + "\n"
    with _self_write_lock:
        with open(LOG_FILE, "a", encoding="utf-8") as log:
            log.write(line)
            log.flush()
            os.fsync(log.fileno())
        _set_append_baseline("log", LOG_FILE)
        _append_evidence_record(line)
        # Chain is computed on the line WITHOUT newline - matches the verifier.
        append_to_evidence_chain(line.rstrip("\r\n"))


def write_log(
    event_type,
    file_path,
    status,
    original_extension,
    current_extension,
    threat,
    quarantined_to=None,
    content_changed=None,
    size_before=None,
    size_after=None,
    mtime_before=None,
    mtime_after=None,
    line_changes=None
):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if content_changed is None:
        content_changed_label = "N/A"
    elif content_changed:
        content_changed_label = "YES"
    else:
        content_changed_label = "NO"

    size_before_label = size_before if size_before is not None else "N/A"
    size_after_label = size_after if size_after is not None else "N/A"
    mtime_before_label = mtime_before if mtime_before else "N/A"
    mtime_after_label = mtime_after if mtime_after else "N/A"
    line_changes_label = (line_changes or "N/A").replace("|", "/")

    entry = (
        f"[{timestamp}] "
        f"PC={PC_NAME} | "
        f"USER={USERNAME} | "
        f"IP={LOCAL_IP} | "
        f"ACTION={event_type} | "
        f"STATUS={status} | "
        f"ORIGINAL_EXT={original_extension} | "
        f"CURRENT_EXT={current_extension} | "
        f"THREAT={threat} | "
        f"CONTENT_CHANGED={content_changed_label} | "
        f"SIZE_BEFORE={size_before_label} | "
        f"SIZE_AFTER={size_after_label} | "
        f"MODIFIED_BEFORE={mtime_before_label} | "
        f"MODIFIED_AFTER={mtime_after_label} | "
        f"QUARANTINED_TO={quarantined_to if quarantined_to else 'N/A'} | "
        f"LINE_CHANGES={line_changes_label} | "
        f"FILE={file_path}\n"
    )

    try:
        _append_activity_line(entry)
    except Exception as error:
        print(f"Log error: {error}")


# ==========================================================
# WINDOWS POPUP
# ==========================================================

def show_popup(
    event_type,
    file_path,
    status,
    original_extension,
    current_extension,
    threat,
    quarantined_to=None,
    content_changed=None,
    line_changes=None
):

    file_name = os.path.basename(file_path)

    title = "SUSPICIOUS FILE DETECTED" if status == "SUSPICIOUS" else "File Access Monitoring Alert"

    message = (
        f"Computer: {PC_NAME}\n"
        f"User: {USERNAME}\n"
        f"IP: {LOCAL_IP}\n\n"
        f"File: {file_name}\n"
        f"Action: {event_type}\n"
        f"Status: {status}\n\n"
        f"Original Format: {original_extension}\n"
        f"Current Format: {current_extension}\n"
        f"Threat: {threat}"
    )

    if content_changed:
        message += "\nContent: CHANGED (hash mismatch)"

        if line_changes:
            first_change = line_changes.split(" | ")[0]
            message += f"\n{first_change}"

    if quarantined_to:
        message += "\n\nFile was moved to quarantine."

    if WINDOWS_POPUP_ENABLED:
        try:
            toast = Notification(
                app_id="File Access Monitoring System",
                title=title,
                msg=message
            )
            toast.set_audio(audio.Default, loop=False)
            toast.show()
        except Exception as error:
            # Popups only work in a normal logged-in user session (not a Windows Service).
            print(f"Notification error: {error}")


# ==========================================================
# EMAIL ALERT WRAPPER FOR MONITORING EVENTS
# ==========================================================

def send_alert_email(
    event_type,
    file_path,
    status,
    original_extension,
    current_extension,
    threat,
    quarantined_to=None,
    content_changed=None,
    line_changes=None
):

    suspicious = status in EMAIL_TRIGGER_STATUSES
    edited = bool(content_changed) and EMAIL_ON_EDIT

    # Only email for suspicious activity or a REAL edit (content changed).
    # Opening / touching a file never sends an email.
    if not (suspicious or edited):
        return

    file_name = os.path.basename(file_path)

    if suspicious:
        subject = f"ALERT: Suspicious File Activity on {PC_NAME} ({file_name})"
    else:
        subject = f"ALERT: File Edited on {PC_NAME} ({file_name})"

    body = (
        f"File Access Monitoring System - Alert\n"
        f"{'=' * 45}\n"
        f"Computer   : {PC_NAME}\n"
        f"User       : {USERNAME}\n"
        f"IP         : {LOCAL_IP}\n"
        f"Time       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
        f"File       : {file_path}\n"
        f"Action     : {event_type}\n"
        f"Status     : {status}\n"
        f"Original   : {original_extension}\n"
        f"Current    : {current_extension}\n"
        f"Threat     : {threat}\n"
    )

    if content_changed:
        body += "Content    : CHANGED (hash mismatch)\n"

        if line_changes:
            body += "\nLine-level changes:\n"
            for change in line_changes.split(" | "):
                body += f"  - {change}\n"

    if quarantined_to:
        body += f"Quarantined to: {quarantined_to}\n"

    send_email_alert(subject, body, file_path=file_path)


# ==========================================================
# FILE MONITOR
# ==========================================================

class FileMonitor(FileSystemEventHandler):

    # ======================================================
    # PROCESS FILE EVENT
    # ======================================================

    def process_event(self, event_type, file_path, original_extension=None):

        # Sentinel's own files / harmless system helper files: never alert.
        if is_internal_path(file_path):
            return

        # Our own restore/quarantine actions must not raise alerts.
        if _is_suppressed(file_path):
            return

        current_extension = os.path.splitext(file_path)[1].lower()

        if current_extension in TEMP_EXTENSIONS:
            return

        # Skip phantom echo events for files already handled/removed.
        if (
            not os.path.isfile(file_path)
            and file_path not in file_registry
            and event_type != "DELETED"
        ):
            return

        # --------------------------------------------------
        # SCAN
        # --------------------------------------------------

        threat = "NONE"

        if os.path.isfile(file_path):
            time.sleep(0.5)
            threat = scan_file(file_path)

        # A file TYPE (.py, .js, ...) is only suspicious when it first appears.
        # Ordinary edits of an existing file of that type are not threats.
        if threat == "SUSPICIOUS FILE TYPE" and event_type == "MODIFIED":
            threat = "NONE"

        is_hidden = False

        if os.path.isfile(file_path):
            is_hidden = is_hidden_file(file_path)

            if is_hidden and threat == "NONE":
                threat = "HIDDEN FILE"

        # A hidden file is reported ONCE (when first seen hidden), then only
        # again if its content changes.
        already_hidden_alerted = bool(file_registry.get(file_path, {}).get("hidden_alerted", False))

        # --------------------------------------------------
        # ORIGINAL EXTENSION
        # --------------------------------------------------

        if original_extension is None:
            if file_path in file_registry:
                original_extension = file_registry[file_path].get(
                    "original_extension", current_extension
                )
            else:
                original_extension = current_extension

        if original_extension in TEMP_EXTENSIONS:
            original_extension = current_extension

        # --------------------------------------------------
        # CONTENT HASH (SHA-256)
        # --------------------------------------------------

        new_hash = None

        if os.path.isfile(file_path):
            new_hash = compute_file_hash(file_path)

        old_hash = None

        if file_path in file_registry:
            old_hash = file_registry[file_path].get("hash")

        content_changed = (
            old_hash is not None
            and new_hash is not None
            and old_hash != new_hash
        )

        # --------------------------------------------------
        # TOUCH != EDIT
        # --------------------------------------------------
        # File was only opened/saved/touched and the bytes are IDENTICAL:
        # not an edit -> no alert, no popup, no email, no log entry.

        if (
            event_type == "MODIFIED"
            and old_hash is not None
            and new_hash is not None
            and old_hash == new_hash
            and original_extension == current_extension
            and not (is_hidden and not already_hidden_alerted)
        ):
            return

        # Exact changed lines (text files) + refresh snapshots.
        line_diff_summary = get_line_diff_summary(file_path, content_changed)

        # --------------------------------------------------
        # BEFORE / AFTER METADATA
        # --------------------------------------------------

        size_after = None
        mtime_after = None

        if os.path.isfile(file_path):
            try:
                file_stat = os.stat(file_path)
                size_after = file_stat.st_size
                mtime_after = datetime.fromtimestamp(
                    file_stat.st_mtime
                ).strftime("%Y-%m-%d %H:%M:%S")
            except OSError:
                pass

        size_before = None
        mtime_before = None

        if file_path in file_registry:
            size_before = file_registry[file_path].get("size")
            mtime_before = file_registry[file_path].get("modified_time")

        # --------------------------------------------------
        # EXTENSION CHANGE / STATUS
        # --------------------------------------------------

        extension_changed = original_extension != current_extension

        status = "AUTHORIZED"

        if extension_changed:
            status = "SUSPICIOUS"

        if threat != "NONE":
            status = "SUSPICIOUS"

        # --------------------------------------------------
        # QUARANTINE
        # --------------------------------------------------

        quarantined_to = None

        should_quarantine = (
            threat in QUARANTINE_ON_THREAT_TYPES
            or (extension_changed and QUARANTINE_ON_EXTENSION_MISMATCH)
        )

        if should_quarantine:
            quarantined_to = quarantine_file(file_path)

        # --------------------------------------------------
        # SAVE REGISTRY
        # --------------------------------------------------

        if quarantined_to:
            if file_path in file_registry:
                del file_registry[file_path]
        else:
            file_registry[file_path] = {
                "original_extension": original_extension,
                "last_extension": current_extension,
                "last_event": event_type,
                "last_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "hash": new_hash,
                "size": size_after,
                "modified_time": mtime_after,
                "hidden_alerted": bool(is_hidden)
            }

        save_registry()

        # --------------------------------------------------
        # WRITE LOG
        # --------------------------------------------------

        write_log(
            event_type,
            file_path,
            status,
            original_extension,
            current_extension,
            threat,
            quarantined_to,
            content_changed,
            size_before,
            size_after,
            mtime_before,
            mtime_after,
            line_diff_summary
        )

        # --------------------------------------------------
        # TERMINAL
        # --------------------------------------------------

        print()
        print("==========================================")
        print("      FILE ACCESS MONITORING ALERT")
        print("==========================================")
        print(f"Computer          : {PC_NAME}")
        print(f"User              : {USERNAME}")
        print(f"IP                : {LOCAL_IP}")
        print(f"File              : {file_path}")
        print(f"Action            : {event_type}")
        print(f"Status            : {status}")
        print(f"Original Format   : {original_extension}")
        print(f"Current Format    : {current_extension}")
        print(f"Threat            : {threat}")
        print(f"Content Changed   : {'YES' if content_changed else 'NO'}")
        if size_before is not None or size_after is not None:
            print(f"Size (Before/After): {size_before or 'N/A'} -> {size_after or 'N/A'} bytes")
        if mtime_before or mtime_after:
            print(f"Modified (Before/After): {mtime_before or 'N/A'} -> {mtime_after or 'N/A'}")
        if line_diff_summary:
            print("Line Changes:")
            for change in line_diff_summary.split(" | "):
                print(f"  - {change}")
        if quarantined_to:
            print(f"Quarantined To    : {quarantined_to}")
        print("==========================================")

        # --------------------------------------------------
        # POPUP + EMAIL
        # --------------------------------------------------

        show_popup(
            event_type,
            file_path,
            status,
            original_extension,
            current_extension,
            threat,
            quarantined_to,
            content_changed,
            line_diff_summary
        )

        send_alert_email(
            event_type,
            file_path,
            status,
            original_extension,
            current_extension,
            threat,
            quarantined_to,
            content_changed,
            line_diff_summary
        )

    # ======================================================
    # DEBOUNCE SCHEDULER
    # ======================================================

    def _schedule_process(self, event_type, file_path, original_extension=None):

        with _debounce_lock:

            # Keep the FIRST event type seen in this burst.
            if file_path not in _pending_event_type:
                _pending_event_type[file_path] = event_type

            existing_timer = _pending_timers.get(file_path)

            if existing_timer:
                existing_timer.cancel()

            timer = threading.Timer(
                DEBOUNCE_SECONDS,
                self._run_debounced,
                args=(file_path, original_extension)
            )
            timer.daemon = True

            _pending_timers[file_path] = timer

            timer.start()

    def _run_debounced(self, file_path, original_extension=None):

        with _debounce_lock:
            event_type = _pending_event_type.pop(file_path, "MODIFIED")
            _pending_timers.pop(file_path, None)

        try:
            self.process_event(event_type, file_path, original_extension)
        except Exception as error:
            print(f"Event processing error: {error}")

    # ======================================================
    # CREATE
    # ======================================================

    def on_created(self, event):

        if event.is_directory:
            return

        if is_internal_path(event.src_path):
            return

        if os.path.splitext(event.src_path)[1].lower() in TEMP_EXTENSIONS:
            return

        self._schedule_process("CREATED", event.src_path)

    # ======================================================
    # MODIFY
    # ======================================================

    def on_modified(self, event):

        if event.is_directory:
            return

        if is_internal_path(event.src_path):
            return

        if os.path.splitext(event.src_path)[1].lower() in TEMP_EXTENSIONS:
            return

        self._schedule_process("MODIFIED", event.src_path)

    # ======================================================
    # DELETE
    # ======================================================

    def on_deleted(self, event):

        if event.is_directory:
            return

        if is_internal_path(event.src_path):
            return

        extension = os.path.splitext(event.src_path)[1].lower()

        if extension in TEMP_EXTENSIONS:
            return

        # Echo of our own quarantine/restore move.
        if _is_suppressed(event.src_path):
            return

        with _debounce_lock:
            pending_timer = _pending_timers.pop(event.src_path, None)
            _pending_event_type.pop(event.src_path, None)
            if pending_timer:
                pending_timer.cancel()

        old_data = file_registry.get(event.src_path, {})

        original_extension = old_data.get("original_extension", extension)

        if original_extension in TEMP_EXTENSIONS:
            original_extension = extension

        current_extension = extension

        write_log(
            "DELETED",
            event.src_path,
            "AUTHORIZED",
            original_extension,
            current_extension,
            "NONE"
        )

        print()
        print("==========================================")
        print("             FILE DELETED")
        print("==========================================")
        print(f"Computer          : {PC_NAME}")
        print(f"User              : {USERNAME}")
        print(f"IP                : {LOCAL_IP}")
        print(f"File              : {event.src_path}")
        print("Action            : DELETED")
        print(f"Original Format   : {original_extension}")
        print(f"Current Format    : {current_extension}")
        print("==========================================")

        if event.src_path in file_registry:
            del file_registry[event.src_path]
            save_registry()

        # NOTE: the snapshot is intentionally KEPT so the deleted file can be
        # restored from the dashboard.

        show_popup(
            "DELETED",
            event.src_path,
            "AUTHORIZED",
            original_extension,
            current_extension,
            "NONE"
        )

        if EMAIL_ON_DELETE:

            subject = (
                f"ALERT: Protected File Deleted on {PC_NAME} "
                f"({os.path.basename(event.src_path)})"
            )

            body = (
                f"File Access Monitoring System - Alert\n"
                f"{'=' * 45}\n"
                f"Computer   : {PC_NAME}\n"
                f"User       : {USERNAME}\n"
                f"IP         : {LOCAL_IP}\n"
                f"Time       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
                f"File       : {event.src_path}\n"
                f"Action     : DELETED\n"
                f"Original   : {original_extension}\n"
                f"Current    : {current_extension}\n"
                f"\nA snapshot of the file is kept - restore it from the "
                f"Sentinel dashboard (Snapshots tab).\n"
            )

            send_email_alert(
                subject, body,
                file_path=event.src_path,
                cooldown_key=f"DELETE:{event.src_path}"
            )

    # ======================================================
    # RENAME
    # ======================================================

    def on_moved(self, event):

        if event.is_directory:
            return

        old_path = event.src_path
        new_path = event.dest_path

        if is_internal_path(old_path) or is_internal_path(new_path):
            return

        old_extension = os.path.splitext(old_path)[1].lower()
        new_extension = os.path.splitext(new_path)[1].lower()

        if old_extension in TEMP_EXTENSIONS:
            return

        if new_extension in TEMP_EXTENSIONS:
            return

        with _debounce_lock:
            pending_timer = _pending_timers.pop(old_path, None)
            _pending_event_type.pop(old_path, None)
            if pending_timer:
                pending_timer.cancel()

        old_data = file_registry.get(old_path, {})

        original_extension = old_data.get("original_extension", old_extension)

        if original_extension in TEMP_EXTENSIONS:
            original_extension = old_extension

        if old_path in file_registry:
            del file_registry[old_path]
            save_registry()

        time.sleep(1)

        self.process_event("RENAMED", new_path, original_extension)


# ==========================================================
# MONITORING TAMPER DETECTION
# ==========================================================
# Watches the monitor's OWN files:
#   activity_log.txt / evidence_chain.log -> append-only; alert only if existing
#       entries are edited/removed or the file is deleted (NEW lines are normal)
#   file_registry.json -> alert if changed by anything other than the monitor
#   this script        -> alert on any change (turn WATCH_SCRIPT_FILE off while
#       you are editing the script)

WATCH_SCRIPT_FILE = True

TAMPER_WATCH_FILES = {
    os.path.normcase(LOG_FILE),
    os.path.normcase(REGISTRY_FILE),
    os.path.normcase(EVIDENCE_CHAIN_FILE),
}

if WATCH_SCRIPT_FILE:
    TAMPER_WATCH_FILES.add(os.path.normcase(os.path.abspath(__file__)))


def _load_persisted_settings():
    """Load dashboard-controlled settings."""
    global WATCHED_FOLDERS, EMAIL_ENABLED, QUARANTINE_ENABLED
    global EVIDENCE_CHAIN_ENABLED, WATCH_SCRIPT_FILE, WINDOWS_POPUP_ENABLED
    global QUARANTINE_ON_EXTENSION_MISMATCH
    global SENDER_EMAIL, RECEIVER_EMAILS, SMTP_SERVER, SMTP_PORT
    if not os.path.isfile(SETTINGS_FILE):
        return
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        folders = data.get("watched_folders")
        if isinstance(folders, list):
            cleaned = []
            for folder in folders:
                if isinstance(folder, str) and folder.strip():
                    path = os.path.abspath(os.path.expanduser(folder.strip()))
                    if os.path.isdir(path) and path not in cleaned:
                        cleaned.append(path)
            if cleaned:
                WATCHED_FOLDERS = cleaned
        for name in ("email_enabled", "quarantine_enabled", "evidence_chain_enabled",
                     "watch_script_file", "windows_popup_enabled",
                     "quarantine_on_extension_mismatch"):
            if name in data and isinstance(data[name], bool):
                globals()[name.upper()] = data[name]

        # Email account settings (set from Dashboard -> Settings)
        sender = data.get("sender_email")
        if isinstance(sender, str) and _is_email(sender):
            SENDER_EMAIL = sender.strip().lower()
        if "receiver_emails" in data:
            RECEIVER_EMAILS = _clean_emails(data.get("receiver_emails"))
        if isinstance(data.get("smtp_server"), str) and data["smtp_server"].strip():
            SMTP_SERVER = data["smtp_server"].strip()
        if isinstance(data.get("smtp_port"), int) and 1 <= data["smtp_port"] <= 65535:
            SMTP_PORT = data["smtp_port"]

        script_path = os.path.normcase(os.path.abspath(__file__))
        if WATCH_SCRIPT_FILE:
            TAMPER_WATCH_FILES.add(script_path)
        else:
            TAMPER_WATCH_FILES.discard(script_path)
    except (OSError, ValueError, TypeError) as error:
        print(f"Settings load warning: {error}")


def _save_persisted_settings():
    data = {
        "watched_folders": WATCHED_FOLDERS,
        "email_enabled": EMAIL_ENABLED,
        "quarantine_enabled": QUARANTINE_ENABLED,
        "quarantine_on_extension_mismatch": QUARANTINE_ON_EXTENSION_MISMATCH,
        "evidence_chain_enabled": EVIDENCE_CHAIN_ENABLED,
        "watch_script_file": WATCH_SCRIPT_FILE,
        "windows_popup_enabled": WINDOWS_POPUP_ENABLED,
        "sender_email": SENDER_EMAIL,
        "receiver_emails": RECEIVER_EMAILS,
        "smtp_server": SMTP_SERVER,
        "smtp_port": SMTP_PORT,
    }
    temp_file = SETTINGS_FILE + ".tmp"
    try:
        with open(temp_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_file, SETTINGS_FILE)
        return True, "Settings saved"
    except OSError as error:
        try:
            if os.path.exists(temp_file):
                os.remove(temp_file)
        except OSError:
            pass
        return False, str(error)


_load_persisted_settings()
_ensure_evidence_records()


def raise_tamper_alert(description, file_path):

    print()
    print("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
    print("   CRITICAL: MONITORING TAMPER DETECTED")
    print("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
    print(f"File   : {file_path}")
    print(f"Detail : {description}")
    print("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")

    subject = f"CRITICAL: Monitoring Tampering Attempt on {PC_NAME}"

    body = (
        f"File Access Monitoring System - CRITICAL ALERT\n"
        f"{'=' * 50}\n"
        f"Computer   : {PC_NAME}\n"
        f"User       : {USERNAME}\n"
        f"IP         : {LOCAL_IP}\n"
        f"Time       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
        f"{description}\n"
        f"File affected: {file_path}\n\n"
        f"This suggests someone may be trying to disable or erase "
        f"evidence from the monitoring system itself.\n"
    )

    # One email per tampered file per cooldown window, so a repeating tamper
    # event cannot flood (and get blocked by) the sender Gmail account.
    send_email_alert(subject, body, file_path=file_path,
                     cooldown_key=f"TAMPER:{file_path}")

    if WINDOWS_POPUP_ENABLED:
        try:
            toast = Notification(
                app_id="File Access Monitoring System",
                title="CRITICAL: Monitoring Tampering Detected",
                msg=f"{description}\nFile: {file_path}"
            )
            toast.set_audio(audio.Default, loop=False)
            toast.show()
        except Exception as error:
            print(f"Notification error: {error}")


class TamperWatcher(FileSystemEventHandler):

    def _check(self, event_type, file_path):

        normalized = os.path.normcase(os.path.abspath(file_path))

        if normalized not in TAMPER_WATCH_FILES:
            return

        append_keys = {
            os.path.normcase(LOG_FILE): "log",
            os.path.normcase(EVIDENCE_CHAIN_FILE): "evidence",
        }

        # ---- activity log + evidence chain: append-only ----
        if normalized in append_keys:
            key = append_keys[normalized]

            for _ in range(4):
                with _self_write_lock:
                    if os.path.isfile(file_path) and _append_only_intact(key, file_path):
                        return   # only new lines were added - normal
                time.sleep(0.5)

            exists = os.path.isfile(file_path)

            raise_tamper_alert(
                "Existing entries were edited or removed."
                if exists else "File was DELETED externally.",
                file_path
            )

            with _self_write_lock:
                if os.path.isfile(file_path):
                    _set_append_baseline(key, file_path)
                else:
                    _append_baseline[key] = (0, None)
            return

        # ---- registry: compare with the hash of our own last write ----
        if normalized == os.path.normcase(REGISTRY_FILE):

            for _ in range(TAMPER_CHECK_RETRIES):
                with _self_write_lock:
                    current_hash = compute_file_hash(file_path)
                    if (current_hash is not None
                            and current_hash == _self_write_signature.get("registry")):
                        return
                time.sleep(TAMPER_CHECK_INTERVAL_SECONDS)

            raise_tamper_alert(
                "Registry file was modified/deleted externally.", file_path
            )

            with _self_write_lock:
                _self_write_signature["registry"] = compute_file_hash(file_path)
            return

        # ---- the monitor script itself ----
        raise_tamper_alert("Monitor script was modified/deleted externally.", file_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._check("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._check("DELETED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._check("DELETED", event.src_path)  # rename-away = loss


# ==========================================================
# SENTINEL WEB DASHBOARD
# ==========================================================
# Reads the monitor's REAL files. No sample/fake data.
# Open: http://127.0.0.1:8765
# ==========================================================

DASHBOARD_HOST = "127.0.0.1"
DASHBOARD_PORT = 8765


def _dashboard_json(handler, payload, status=200):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


_ROW_ALIASES = {
    "action": "ACTION", "file": "FILE", "user": "USER", "ip": "IP", "pc": "PC",
    "status": "STATUS", "threat": "THREAT", "original_ext": "ORIGINAL_EXT",
    "current_ext": "CURRENT_EXT", "content_changed": "CONTENT_CHANGED",
    "quarantined_to": "QUARANTINED_TO", "line_changes": "LINE_CHANGES",
    "size_before": "SIZE_BEFORE", "size_after": "SIZE_AFTER",
}


def _dashboard_parse_line(line):
    line = line.rstrip("\r\n")
    if not line:
        return None

    item = {"raw": line}

    m = re.match(r"^\[([^\]]+)\]\s*(.*)$", line)
    if m:
        item["timestamp"] = m.group(1)
        rest = m.group(2)
    else:
        item["timestamp"] = ""
        rest = line

    for part in [p.strip() for p in rest.split(" | ")]:
        if "=" in part:
            key, value = part.split("=", 1)
            item[key.strip()] = value.strip()

    if "ACTION" in item:
        item["kind"] = "activity"
        item["alert"] = item.get("STATUS", "").upper() == "SUSPICIOUS"
    elif "EMAIL_ALERT" in rest:
        item["kind"] = "email"
        item["alert"] = True
    elif "MONITOR STARTED" in rest:
        item["kind"] = "system"
        item["alert"] = False
    else:
        item["kind"] = "other"
        item["alert"] = False

    # Lowercase keys that the dashboard reads.
    for low, up in _ROW_ALIASES.items():
        if up in item:
            item[low] = item[up]

    if item["kind"] == "email":
        item["action"] = "EMAIL_ALERT"
        item["status"] = item.get("RESULT", "")
        item["file"] = item.get("FILE", "")
    elif item["kind"] == "system":
        item["action"] = "MONITOR STARTED"
        item["file"] = item.get("LOG_FILE", "")

    return item


def _dashboard_read_activity():
    rows = []
    if not os.path.isfile(LOG_FILE):
        return rows

    try:
        with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                row = _dashboard_parse_line(line)
                if row:
                    rows.append(row)
    except Exception as error:
        return [{"kind": "error", "raw": str(error), "timestamp": ""}]

    return rows


def _dashboard_files():
    result = []
    for path, data in list(file_registry.items()):
        result.append({
            "path": path,
            "name": os.path.basename(path),
            "original_extension": data.get("original_extension"),
            "last_extension": data.get("last_extension"),
            "last_event": data.get("last_event"),
            "last_seen": data.get("last_seen"),
            "hash": data.get("hash"),
            "size": data.get("size"),
            "modified_time": data.get("modified_time"),
            "exists": os.path.isfile(path),
            "hidden": is_hidden_file(path) if os.path.isfile(path) else False,
        })
    result.sort(key=lambda x: x.get("last_seen") or "", reverse=True)
    return result


def _dashboard_directory_items(folder):
    items = []
    if not os.path.isdir(folder):
        return items

    try:
        for name in os.listdir(folder):
            path = os.path.join(folder, name)
            try:
                st = os.stat(path)
                items.append({
                    "name": name,
                    "path": path,
                    "size": st.st_size if os.path.isfile(path) else None,
                    "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                    "type": "file" if os.path.isfile(path) else "folder",
                })
            except OSError:
                pass
    except OSError:
        pass

    items.sort(key=lambda x: x.get("modified") or "", reverse=True)
    return items


def _dashboard_quarantine_items():
    """Quarantine listing, enriched with each file's original path."""
    items = [i for i in _dashboard_directory_items(QUARANTINE_FOLDER) if i["type"] == "file"]
    with _manifest_lock:
        manifest = _load_json_map(QUARANTINE_MANIFEST_FILE)
    for item in items:
        item["original_path"] = manifest.get(item["name"])
        item["display_name"] = (
            os.path.basename(item["original_path"]) if item["original_path"] else item["name"]
        )
    return items


def _dashboard_snapshot_items():
    """List only timestamped snapshots containing the file version BEFORE an edit.

    The untimestamped <md5>.snapshot file is an internal baseline used by the
    monitor for change detection; it is not a user-facing snapshot.
    """
    items = [
        i for i in _dashboard_directory_items(SNAPSHOT_FOLDER)
        if i["type"] == "file"
        and i["name"].endswith(".snapshot")
        and "_" in i["name"][:-len(".snapshot")]
    ]
    with _manifest_lock:
        manifest = _load_json_map(SNAPSHOT_MANIFEST_FILE)
    for item in items:
        orig = manifest.get(item["name"])
        item["original_path"] = orig
        item["display_name"] = os.path.basename(orig) if orig else item["name"]
        parts = item["name"][:-len(".snapshot")].split("_", 1)
        label = "Before edit"
        if len(parts) == 2:
            try:
                label = "Before edit: " + datetime.strptime(
                    parts[1][:15], "%Y%m%d_%H%M%S"
                ).strftime("%Y-%m-%d %H:%M:%S")
            except ValueError:
                label = "Older version"
        item["label"] = label
    return items


def _dashboard_restore_quarantine(name):
    """Move a quarantined file back to where it came from."""
    name = os.path.basename(str(name or "").strip())
    if not name:
        return False, "Quarantined file name is required"

    quarantine_path = os.path.join(QUARANTINE_FOLDER, name)
    if not os.path.isfile(quarantine_path):
        return False, "That file is not in quarantine"

    with _manifest_lock:
        manifest = _load_json_map(QUARANTINE_MANIFEST_FILE)
        original_path = manifest.get(name)

    if not original_path:
        # No manifest record: strip the "YYYYMMDD_HHMMSS_" prefix and put it
        # back in the default protected folder.
        stripped = name.split("_", 2)[-1] if name.count("_") >= 2 else name
        original_path = os.path.join(PROTECTED_FOLDER, stripped)

    try:
        target_dir = os.path.dirname(original_path)
        if target_dir:
            os.makedirs(target_dir, exist_ok=True)
        if os.path.exists(original_path):
            return False, f"A file already exists at the restore location: {original_path}"
        _suppress_events(original_path)
        shutil.move(quarantine_path, original_path)
    except OSError as error:
        return False, f"Restore failed: {error}"

    _register_file(original_path, "RESTORED")
    save_snapshot(original_path)

    with _manifest_lock:
        manifest = _load_json_map(QUARANTINE_MANIFEST_FILE)
        manifest.pop(name, None)
        _save_json_map(QUARANTINE_MANIFEST_FILE, manifest)

    ext = os.path.splitext(original_path)[1].lower()
    write_log("RESTORED", original_path, "AUTHORIZED", ext, ext, "NONE")

    return True, f"Restored to: {original_path}"


def _dashboard_restore_snapshot(name):
    """Overwrite (or re-create) a file with the exact bytes saved in a snapshot."""
    name = os.path.basename(str(name or "").strip())
    if not name or not name.endswith(".snapshot"):
        return False, "Snapshot name is required"

    snapshot_path = os.path.join(SNAPSHOT_FOLDER, name)
    if not os.path.isfile(snapshot_path):
        return False, "That snapshot no longer exists"

    with _manifest_lock:
        manifest = _load_json_map(SNAPSHOT_MANIFEST_FILE)
        original_path = manifest.get(name)

    if not original_path:
        return False, "No original file path is recorded for this snapshot"

    try:
        target_dir = os.path.dirname(original_path)
        if target_dir:
            os.makedirs(target_dir, exist_ok=True)
        _suppress_events(original_path)
        shutil.copy2(snapshot_path, original_path)       # byte-exact
    except OSError as error:
        return False, f"Restore failed: {error}"

    # Restoring an OLDER version: keep the version we just replaced.
    if name != os.path.basename(get_snapshot_path(original_path)):
        save_snapshot(original_path, keep_previous=True)

    _register_file(original_path, "RESTORED")

    ext = os.path.splitext(original_path)[1].lower()
    write_log("RESTORED", original_path, "AUTHORIZED", ext, ext, "NONE")

    return True, f"Restored snapshot content to: {original_path}"


def _dashboard_verify_chain():
    """Verify every current activity_log line against the append-only chain."""
    if not EVIDENCE_CHAIN_ENABLED:
        return {"verified": False, "reason": "Evidence chain is disabled", "entries": 0, "checked": 0, "latest_hash": GENESIS_HASH}
    try:
        with _self_write_lock:
            with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
                log_lines = [line.rstrip("\r\n") for line in f if line.rstrip("\r\n")]
            with open(EVIDENCE_CHAIN_FILE, "r", encoding="utf-8", errors="replace") as f:
                chain = [line.strip() for line in f if line.strip()]
    except OSError as error:
        return {"verified": False, "reason": str(error), "entries": 0, "checked": 0, "latest_hash": GENESIS_HASH}

    checked = min(len(log_lines), len(chain))
    previous = GENESIS_HASH
    for i in range(checked):
        expected = hashlib.sha256((previous + EVIDENCE_CHAIN_SALT + log_lines[i]).encode("utf-8")).hexdigest()
        if expected != chain[i]:
            return {"verified": False, "reason": f"Hash mismatch at evidence entry {i + 1}", "entries": len(chain), "checked": i + 1, "latest_hash": chain[-1] if chain else GENESIS_HASH}
        previous = chain[i]
    if len(log_lines) != len(chain):
        return {"verified": False, "reason": f"Record/hash count mismatch: log={len(log_lines)}, chain={len(chain)}", "entries": len(chain), "checked": checked, "latest_hash": chain[-1] if chain else GENESIS_HASH}
    return {"verified": True, "reason": "Hash chain verified", "entries": len(chain), "checked": checked, "latest_hash": chain[-1] if chain else GENESIS_HASH}


def _dashboard_evidence():
    result = _dashboard_verify_chain()
    result.update({
        "enabled": EVIDENCE_CHAIN_ENABLED,
        "file": EVIDENCE_CHAIN_FILE,
        "records_file": EVIDENCE_RECORDS_FILE,
        "genesis": GENESIS_HASH,
        "records": _read_evidence_records(),
    })
    return result


def _dashboard_open_path(path):
    path = os.path.abspath(os.path.expanduser(str(path or "").strip()))
    allowed_roots = [os.path.abspath(SNAPSHOT_FOLDER), os.path.abspath(QUARANTINE_FOLDER)]
    try:
        allowed = any(os.path.commonpath([path, root]) == root for root in allowed_roots)
    except ValueError:
        allowed = False
    if not allowed:
        return False, "Opening is allowed only for Sentinel snapshot/quarantine files"
    if not os.path.isfile(path):
        return False, "File does not exist"
    try:
        os.startfile(path)
        return True, f"Opened: {path}"
    except Exception as error:
        return False, f"Could not open file: {error}"


# ==========================================================
# IN-DASHBOARD FILE VIEWER (files, snapshots, quarantine, vault)
# ==========================================================
# Files are only ever READ and shown as plain text / hex / image.
# They are never executed, so quarantined malware is safe to view.
# Vault files are decrypted IN MEMORY only - no readable copy is written to disk.

VIEW_MAX_BYTES = 200 * 1024
IMAGE_TYPES = {
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
    ".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp",
}


def _in_watched_folder(path):
    p = os.path.abspath(path)
    for folder in WATCHED_FOLDERS:
        root = os.path.abspath(folder)
        try:
            if os.path.commonpath([p, root]) == root:
                return True
        except ValueError:
            pass
    return False


def _resolve_view_target(kind, ident):
    """Map a dashboard request to (real_path, display_name, original_path, error).
    Only monitored files, snapshots and quarantined files can be opened.
    (Vault files are handled separately because they must be decrypted.)"""
    ident = str(ident or "").strip()
    if not ident:
        return None, None, None, "Nothing selected"

    if kind == "file":
        path = os.path.abspath(ident)
        known = any(os.path.normcase(k) == os.path.normcase(path) for k in file_registry)
        if is_internal_path(path) or not (known or _in_watched_folder(path)):
            return None, None, None, "This file is not in a monitored folder"
        return path, os.path.basename(path), path, None

    name = os.path.basename(ident)

    if kind == "snapshot":
        folder, manifest_file = SNAPSHOT_FOLDER, SNAPSHOT_MANIFEST_FILE
    elif kind == "quarantine":
        folder, manifest_file = QUARANTINE_FOLDER, QUARANTINE_MANIFEST_FILE
    else:
        return None, None, None, "Unknown item type"

    with _manifest_lock:
        original = _load_json_map(manifest_file).get(name)
    display = os.path.basename(original) if original else name
    return os.path.join(folder, name), display, original, None


def _hex_dump(data):
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hexa = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08x}  {hexa:<47}  {text}")
    return "\n".join(lines)


def _dashboard_view_file(kind, ident):
    if kind == "vault":
        return _dashboard_view_vault(ident)

    path, display, original, error = _resolve_view_target(kind, ident)
    if error:
        return {"ok": False, "message": error}
    if not os.path.isfile(path):
        return {"ok": False, "message": "File no longer exists on disk. If it was deleted, look in Snapshots."}

    ext = os.path.splitext(display)[1].lower()
    try:
        st = os.stat(path)
        with open(path, "rb") as f:
            data = f.read(VIEW_MAX_BYTES + 1)
    except OSError as error:
        return {"ok": False, "message": f"Could not read file: {error}"}

    result = {
        "ok": True,
        "kind": kind,
        "name": display,
        "path": original or path,
        "ext": ext,
        "size": st.st_size,
        "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
        "sha256": compute_file_hash(path) if st.st_size <= MAX_SNAPSHOT_FILE_SIZE_BYTES else None,
        "truncated": len(data) > VIEW_MAX_BYTES,
    }
    data = data[:VIEW_MAX_BYTES]

    if ext in IMAGE_TYPES:
        result["mode"] = "image"
        result["url"] = "/api/raw?" + urlencode({"kind": kind, "id": ident})
    elif b"\x00" in data[:8192]:
        result["mode"] = "binary"
        result["content"] = _hex_dump(data[:1024])
    else:
        result["mode"] = "text"
        result["content"] = data.decode("utf-8", errors="replace")
    return result


# ==========================================================
# IMPORTANT FILES (encrypted + hidden vault)
# ==========================================================
# Marking a file "Important" does this:
#   1. The file is ENCRYPTED and stored in evidence_vault/ (a hidden folder,
#      opaque names like 3fa91c07d2b4.vault).
#   2. The ORIGINAL is deleted from Desktop/Downloads/etc., so nobody browsing
#      the PC can see it. Its snapshots are deleted too.
#   3. The list of protected files (names, paths) is also stored encrypted.
#   4. The encryption key is protected with Windows DPAPI: only YOUR Windows
#      user on THIS computer can use it.
#   5. The files can be seen / opened / restored ONLY after the dashboard is
#      unlocked (Evidence tab: password + OTP). The server checks this - it is
#      not just a hidden button.
#   Restore  = decrypt and put the file back where it came from (normal file).
#   Remove   = permanently delete the protected (encrypted) copy.
# A guard thread checks the vault every few seconds. If a vault file is
# deleted or changed from outside, a CRITICAL alert is raised.
#
# Cipher: SHAKE-256 keystream (key + random nonce) XOR data, then an
# HMAC-SHA256 tag over nonce + ciphertext (encrypt-then-MAC). Python standard
# library only - nothing extra to install.

GUARD_INTERVAL_SECONDS = 2
HIDDEN_RESCAN_SECONDS = 60

VAULT_MAGIC = b"SNTL1"

_important_lock = threading.RLock()
_vault_key_lock = threading.RLock()
_vault_master_cache = {"key": None}
_guard_state = {}      # id -> last handled status
_guard_sig = {}        # id -> last seen vault-file signature
_vault_ok_cache = {}   # id -> (signature, status)


class VaultError(Exception):
    """Something went wrong with the encrypted vault (message is user-friendly)."""


def _write_bytes_atomic(path, data):
    temp = path + ".tmp"
    try:
        with open(temp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        return True
    except OSError:
        try:
            if os.path.exists(temp):
                os.remove(temp)
        except OSError:
            pass
        return False


def _set_hidden(path, on=True):
    """Windows: Hidden + System attributes on/off (no-op elsewhere)."""
    try:
        ctypes.windll.kernel32.SetFileAttributesW(str(path), (0x2 | 0x4) if on else 0x80)
    except Exception:
        pass


def _clear_readonly(path):
    try:
        os.chmod(path, os.stat(path).st_mode | stat.S_IWRITE)
    except OSError:
        pass


def _file_sig(path):
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


# ---------- key + cipher ----------

def _vault_master():
    with _vault_key_lock:
        if _vault_master_cache["key"]:
            return _vault_master_cache["key"]
        try:
            if os.path.isfile(VAULT_KEY_FILE):
                with open(VAULT_KEY_FILE, "r", encoding="ascii") as f:
                    stored = base64.b64decode(f.read().strip())
                key = _dpapi_unprotect(stored) if os.name == "nt" else stored
            else:
                key = secrets.token_bytes(32)
                stored = _dpapi_protect(key) if os.name == "nt" else key
                if not _write_bytes_atomic(VAULT_KEY_FILE, base64.b64encode(stored)):
                    raise VaultError("Could not save the vault key file")
        except VaultError:
            raise
        except Exception as error:
            raise VaultError(
                "The vault key cannot be read. It only works for the same Windows user "
                f"on the same computer where it was created ({error})."
            )
        if len(key) != 32:
            raise VaultError("The vault key file is damaged")
        _vault_master_cache["key"] = key
        return key


def _vault_keys():
    master = _vault_master()
    return (hmac.new(master, b"sentinel-enc", hashlib.sha256).digest(),
            hmac.new(master, b"sentinel-mac", hashlib.sha256).digest())


def _xor_bytes(a, b):
    n = len(a)
    if n == 0:
        return b""
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(n, "big")


def _vault_encrypt(plain):
    enc_key, mac_key = _vault_keys()
    nonce = secrets.token_bytes(16)
    keystream = hashlib.shake_256(enc_key + nonce).digest(len(plain))
    cipher = _xor_bytes(plain, keystream)
    tag = hmac.new(mac_key, VAULT_MAGIC + nonce + cipher, hashlib.sha256).digest()
    return VAULT_MAGIC + nonce + tag + cipher


def _vault_split(blob):
    if not blob or len(blob) < 53 or not blob.startswith(VAULT_MAGIC):
        return None
    return blob[5:21], blob[21:53], blob[53:]


def _vault_verify(blob):
    """True if the blob is a valid, untouched vault file."""
    parts = _vault_split(blob)
    if parts is None:
        return False
    nonce, tag, cipher = parts
    _, mac_key = _vault_keys()
    expected = hmac.new(mac_key, VAULT_MAGIC + nonce + cipher, hashlib.sha256).digest()
    return hmac.compare_digest(expected, tag)


def _vault_decrypt(blob):
    if not _vault_verify(blob):
        raise VaultError("The encrypted data failed its integrity check (changed or damaged)")
    nonce, _, cipher = _vault_split(blob)
    enc_key, _ = _vault_keys()
    keystream = hashlib.shake_256(enc_key + nonce).digest(len(cipher))
    return _xor_bytes(cipher, keystream)


# ---------- encrypted list of protected files ----------

def _load_important():
    """{id: {original_path, name, sha256, size, added, mtime}}. Raises VaultError
    if the list exists but cannot be decrypted (it is then NEVER overwritten)."""
    if not os.path.isfile(IMPORTANT_FILE):
        return {}
    blob = _read_bytes(IMPORTANT_FILE)
    if not blob:
        return {}
    if not blob.startswith(VAULT_MAGIC):
        raise VaultError("The protected-files list is in an old format. Restart Sentinel once to upgrade it.")
    try:
        data = json.loads(_vault_decrypt(blob).decode("utf-8"))
    except VaultError:
        raise
    except (ValueError, UnicodeDecodeError):
        raise VaultError("The protected-files list is damaged")
    return data if isinstance(data, dict) else {}


def _save_important(data):
    return _write_bytes_atomic(
        IMPORTANT_FILE, _vault_encrypt(json.dumps(data).encode("utf-8"))
    )


def _vault_path(fid):
    fid = str(fid or "")
    if not re.fullmatch(r"[0-9a-f]{12}", fid):
        raise VaultError("Invalid protected-file id")
    return os.path.join(VAULT_FOLDER, fid + ".vault")


def _remove_vault_file(fid):
    try:
        path = _vault_path(fid)
        if os.path.isfile(path):
            _set_hidden(path, False)
            _clear_readonly(path)
            os.remove(path)
    except (VaultError, OSError) as error:
        print(f"Vault file remove warning: {error}")


def _vault_intact(fid):
    """'INTACT', 'VAULT FILE MISSING' or 'VAULT FILE TAMPERED' (cached per file signature)."""
    path = _vault_path(fid)
    sig = _file_sig(path)
    if sig is None:
        return "VAULT FILE MISSING"
    cached = _vault_ok_cache.get(fid)
    if cached and cached[0] == sig:
        return cached[1]
    blob = _read_bytes(path)
    status = "INTACT" if (blob is not None and _vault_verify(blob)) else "VAULT FILE TAMPERED"
    _vault_ok_cache[fid] = (sig, status)
    return status


def _vault_open(fid):
    """Decrypt one protected file IN MEMORY. Returns (entry, plain_bytes)."""
    with _important_lock:
        entry = _load_important().get(str(fid or ""))
    if entry is None:
        raise VaultError("Protected file not found")
    blob = _read_bytes(_vault_path(fid))
    if blob is None:
        raise VaultError("The encrypted vault file is missing (it was deleted outside Sentinel)")
    plain = _vault_decrypt(blob)
    if hashlib.sha256(plain).hexdigest() != entry.get("sha256"):
        raise VaultError("The decrypted file does not match its saved SHA-256")
    return entry, plain


def _label(fid):
    """Name used in logs/alerts instead of the real file name (keeps names private)."""
    return f"[important:{fid}]"


def _unique_path(path):
    if not os.path.exists(path):
        return path
    root, ext = os.path.splitext(path)
    candidate = f"{root} (restored){ext}"
    n = 1
    while os.path.exists(candidate):
        n += 1
        candidate = f"{root} (restored {n}){ext}"
    return candidate


# ---------- dashboard actions ----------

def _dashboard_add_important(path, password):
    if not _password_ok(password):
        return False, "Invalid evidence password"
    path = os.path.abspath(os.path.expanduser(str(path or "").strip()))
    if not os.path.isfile(path):
        return False, "File does not exist"
    if is_internal_path(path):
        return False, "Sentinel's own files cannot be added"
    try:
        size = os.path.getsize(path)
        mtime = os.stat(path).st_mtime
    except OSError as error:
        return False, f"Could not read file: {error}"
    if size > VAULT_MAX_BYTES:
        return False, f"File is larger than {VAULT_MAX_BYTES // (1024 * 1024)} MB"

    with _important_lock:
        try:
            data = _load_important()
            for e in data.values():
                if os.path.normcase(e["original_path"]) == os.path.normcase(path):
                    return False, "This file is already protected"

            plain = _read_bytes(path)
            if plain is None:
                return False, "Could not read file (is it open in another program?)"
            digest = hashlib.sha256(plain).hexdigest()

            fid = secrets.token_hex(6)
            vault_path = _vault_path(fid)
            if not _write_bytes_atomic(vault_path, _vault_encrypt(plain)):
                return False, "Could not write to the evidence vault"
            _set_hidden(vault_path, True)

            # Prove the encrypted copy can be read back before touching the original.
            try:
                check = _vault_decrypt(_read_bytes(vault_path) or b"")
            except VaultError:
                check = None
            if check is None or hashlib.sha256(check).hexdigest() != digest:
                _remove_vault_file(fid)
                return False, "Vault copy verification failed - the original was NOT touched"

            data[fid] = {
                "original_path": path,
                "name": os.path.basename(path),
                "sha256": digest,
                "size": size,
                "mtime": mtime,
                "added": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            if not _save_important(data):
                _remove_vault_file(fid)
                return False, "Could not save the protected-files list - the original was NOT touched"

            # Now remove the readable original. If that fails, undo everything.
            try:
                _suppress_events(path, 20)
                _clear_readonly(path)
                os.remove(path)
            except OSError as error:
                data.pop(fid, None)
                _save_important(data)
                _remove_vault_file(fid)
                return False, f"Could not remove the original (close it in other programs and try again): {error}"
        except VaultError as error:
            return False, str(error)

        _guard_state.pop(fid, None)
        _guard_sig.pop(fid, None)

    # No readable traces left behind.
    with _debounce_lock:
        timer = _pending_timers.pop(path, None)
        _pending_event_type.pop(path, None)
        if timer:
            timer.cancel()
    if path in file_registry:
        del file_registry[path]
        save_registry()
    _purge_snapshots(path)

    write_log("IMPORTANT_ADDED", _label(fid), "AUTHORIZED", "-", "-", "NONE",
              line_changes=f"File encrypted and moved into the hidden vault, SHA-256 {digest}")
    return True, f"Protected: {os.path.basename(path)} was encrypted and moved into the hidden vault"


def _dashboard_restore_important(fid):
    """Decrypt a protected file and put it back at its original place."""
    fid = str(fid or "")
    with _important_lock:
        try:
            data = _load_important()
            entry, plain = _vault_open(fid)

            target = _unique_path(entry["original_path"])
            target_dir = os.path.dirname(target)
            if target_dir:
                os.makedirs(target_dir, exist_ok=True)

            _suppress_events(target, 20)
            if not _write_bytes_atomic(target, plain):
                return False, "Restore failed: could not write the file to its original location"
            try:
                if entry.get("mtime"):
                    os.utime(target, (entry["mtime"], entry["mtime"]))
            except OSError:
                pass

            if compute_file_hash(target) != entry["sha256"]:
                return False, "Restore failed: the written file does not match - the vault copy was kept"

            data.pop(fid, None)
            saved = _save_important(data)
            _remove_vault_file(fid)
        except VaultError as error:
            return False, str(error)
        except OSError as error:
            return False, f"Restore failed: {error}"

        _guard_state.pop(fid, None)
        _guard_sig.pop(fid, None)
        _vault_ok_cache.pop(fid, None)

    if _in_watched_folder(target):
        _register_file(target, "RESTORED")
        save_snapshot(target)

    ext = os.path.splitext(target)[1].lower()
    write_log("IMPORTANT_RESTORED", target, "AUTHORIZED", ext, ext, "NONE",
              line_changes="Decrypted and moved back to its original location")

    note = "" if saved else " (the vault list could not be updated - restart Sentinel)"
    return True, f"Restored to: {target}{note}"


def _dashboard_remove_important(fid, password):
    """Remove the protection: the encrypted copy is deleted permanently."""
    if not _password_ok(password):
        return False, "Invalid evidence password"
    fid = str(fid or "")
    with _important_lock:
        try:
            data = _load_important()
            entry = data.pop(fid, None)
            if entry is None:
                return False, "Protected file not found"
            if not _save_important(data):
                return False, "Could not update the protected-files list"
        except VaultError as error:
            return False, str(error)
        _remove_vault_file(fid)
        _guard_state.pop(fid, None)
        _guard_sig.pop(fid, None)
        _vault_ok_cache.pop(fid, None)

    write_log("IMPORTANT_REMOVED", _label(fid), "AUTHORIZED", "-", "-", "NONE",
              line_changes="Protection removed - encrypted copy permanently deleted")
    return True, "Removed from Important Files. The encrypted copy was permanently deleted."


def _dashboard_important():
    try:
        with _important_lock:
            data = _load_important()
        items = []
        for fid, e in data.items():
            items.append({
                "id": fid,
                "name": e.get("name") or os.path.basename(e.get("original_path", "")),
                "original_path": e.get("original_path"),
                "sha256": e.get("sha256"),
                "size": e.get("size"),
                "added": e.get("added"),
                "status": _vault_intact(fid),
            })
        items.sort(key=lambda x: x.get("added") or "", reverse=True)
        return {"ok": True, "items": items}
    except VaultError as error:
        return {"ok": False, "items": [], "message": str(error)}


def _dashboard_view_vault(fid):
    try:
        entry, plain = _vault_open(fid)
    except VaultError as error:
        return {"ok": False, "message": str(error)}

    name = entry.get("name") or "file"
    ext = os.path.splitext(name)[1].lower()
    result = {
        "ok": True,
        "kind": "vault",
        "name": name,
        "path": entry.get("original_path"),
        "ext": ext,
        "size": len(plain),
        "modified": entry.get("added"),
        "sha256": entry.get("sha256"),
        "truncated": len(plain) > VIEW_MAX_BYTES,
    }
    sample = plain[:VIEW_MAX_BYTES]

    if ext in IMAGE_TYPES:
        result["mode"] = "image"
        result["url"] = "/api/raw?" + urlencode({"kind": "vault", "id": fid})
    elif b"\x00" in sample[:8192]:
        result["mode"] = "binary"
        result["content"] = _hex_dump(sample[:1024])
    else:
        result["mode"] = "text"
        result["content"] = sample.decode("utf-8", errors="replace")

    write_log("IMPORTANT_VIEWED", _label(fid), "AUTHORIZED", "-", "-", "NONE",
              line_changes="Opened inside the dashboard (decrypted in memory only)")
    return result


# ---------- guard + upgrade from the old copy-based version ----------

def _guard_important_once():
    try:
        with _important_lock:
            data = _load_important()
    except VaultError:
        return

    for fid in list(data):
        try:
            sig = _file_sig(_vault_path(fid))
            if fid in _guard_state and _guard_sig.get(fid) == sig:
                continue

            status = _vault_intact(fid)
            _guard_sig[fid] = sig

            if status == "INTACT":
                _guard_state[fid] = status
                continue
            if _guard_state.get(fid) == status:
                continue

            _guard_state[fid] = status
            write_log("IMPORTANT_" + status.replace(" ", "_"), _label(fid), "SUSPICIOUS",
                      "-", "-", "IMPORTANT FILE " + status,
                      line_changes="Encrypted vault file was changed or deleted outside Sentinel")
            raise_tamper_alert(
                f"Protected important file: {status}. "
                "The encrypted vault file was changed or deleted outside Sentinel.",
                _label(fid)
            )
        except VaultError:
            continue


def start_important_guard():
    def _loop():
        while True:
            try:
                _guard_important_once()
            except Exception as error:
                print(f"Important-file guard error: {error}")
            time.sleep(GUARD_INTERVAL_SECONDS)

    threading.Thread(target=_loop, name="ImportantGuard", daemon=True).start()


def _migrate_legacy_important():
    """Older Sentinel kept a plain copy in the vault and left the original in
    place. Convert those entries to the encrypted, hidden vault."""
    if not os.path.isfile(IMPORTANT_FILE):
        return
    raw = _read_bytes(IMPORTANT_FILE)
    if not raw or raw.startswith(VAULT_MAGIC):
        return
    try:
        legacy = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return
    if not isinstance(legacy, dict):
        return

    try:
        if not legacy:
            _save_important({})
            return

        new_entries = {}
        cleanup = []
        for fid, e in legacy.items():
            try:
                orig = e["original_path"]
                old_vault = os.path.join(VAULT_FOLDER, e["vault_name"])
            except (KeyError, TypeError):
                continue
            plain = _read_bytes(old_vault)
            if plain is None:
                plain = _read_bytes(orig)
            if plain is None or len(plain) > VAULT_MAX_BYTES:
                continue
            if not re.fullmatch(r"[0-9a-f]{12}", str(fid)):
                fid = secrets.token_hex(6)
            vault_path = _vault_path(fid)
            if not _write_bytes_atomic(vault_path, _vault_encrypt(plain)):
                continue
            _set_hidden(vault_path, True)
            try:
                mtime = os.stat(orig).st_mtime
            except OSError:
                mtime = None
            new_entries[fid] = {
                "original_path": orig,
                "name": os.path.basename(orig),
                "sha256": hashlib.sha256(plain).hexdigest(),
                "size": len(plain),
                "mtime": mtime,
                "added": e.get("added") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            cleanup.append((orig, old_vault))

        if not new_entries or not _save_important(new_entries):
            print("Important files upgrade skipped (nothing could be converted).")
            return
    except VaultError as error:
        print(f"Important files upgrade skipped: {error}")
        return

    for orig, old_vault in cleanup:
        for p in (old_vault, orig):
            try:
                if os.path.isfile(p):
                    _clear_readonly(p)
                    os.remove(p)
            except OSError as error:
                print(f"Upgrade cleanup warning: {error}")
        file_registry.pop(orig, None)
        _purge_snapshots(orig)
    save_registry()
    print(f"Important files upgraded: {len(new_entries)} file(s) are now encrypted and hidden.")


def start_hidden_watcher(handler):
    """Re-scan for files that BECAME hidden (attribute change) and report each once."""
    def _loop():
        while True:
            time.sleep(HIDDEN_RESCAN_SECONDS)
            try:
                current = set(scan_existing_hidden_files())
                for p in current:
                    if not file_registry.get(p, {}).get("hidden_alerted"):
                        handler.process_event("HIDDEN_SCAN", p)
                changed = False
                for p, d in list(file_registry.items()):
                    if d.get("hidden_alerted") and p not in current and os.path.isfile(p):
                        d["hidden_alerted"] = False
                        changed = True
                if changed:
                    save_registry()
            except Exception as error:
                print(f"Hidden watcher error: {error}")

    threading.Thread(target=_loop, name="HiddenWatcher", daemon=True).start()


# ==========================================================
# EVIDENCE PASSWORD / OTP / UNLOCK SESSIONS
# ==========================================================

def _load_auth():
    try:
        with open(AUTH_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_auth(data):
    try:
        temp = AUTH_FILE + ".tmp"
        with open(temp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, AUTH_FILE)
        return True
    except OSError:
        return False


def _password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200000).hex()
    return salt, digest


def _password_ok(password):
    data = _load_auth()
    if not data.get("password_hash") or not data.get("salt"):
        return False
    _, digest = _password_hash(password, data["salt"])
    return secrets.compare_digest(digest, data["password_hash"])


def _valid_owner_email(value):
    email = str(value or "").strip().lower()
    return bool(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email))


def _auth_owner_email():
    data = _load_auth()
    return str(data.get("owner_email") or "").strip().lower()


def _send_otp_email(code, recipient=None):
    recipient = str(recipient or _auth_owner_email()).strip().lower()
    if not EMAIL_ENABLED or not recipient:
        return False, "Email OTP is not configured. Set the sender email (Settings) and owner email first."
    try:
        _smtp_send(
            "Sentinel Evidence Access OTP",
            f"Your Sentinel Evidence Access OTP is: {code}\n\n"
            f"This code expires in {OTP_EXPIRY_SECONDS // 60} minutes.",
            [recipient],
        )
        return True, f"OTP sent to {recipient}."
    except Exception as error:
        return False, f"Could not send OTP email: {explain_email_error(error)}"


def _session_create():
    """Called after password + OTP are both correct. The browser must send this
    token with every request that touches protected evidence/vault data."""
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _auth_lock:
        for t in [t for t, exp in _sessions.items() if exp < now]:
            del _sessions[t]
        _sessions[token] = now + EVIDENCE_SESSION_SECONDS
    return token


def _session_valid(token):
    if not token:
        return False
    now = time.time()
    with _auth_lock:
        expires = _sessions.get(token)
        if not expires or expires < now:
            _sessions.pop(token, None)
            return False
        _sessions[token] = now + EVIDENCE_SESSION_SECONDS   # stays unlocked while in use
        return True


def _session_end(token):
    with _auth_lock:
        _sessions.pop(token, None)


ACTIVE_OBSERVER = None
ACTIVE_EVENT_HANDLER = None
ACTIVE_WATCHES = {}
OBSERVER_LOCK = threading.RLock()


def _dashboard_add_folder(folder, create=False):
    """Add a folder to the live watchdog and persist the setting."""
    global WATCHED_FOLDERS
    folder = os.path.abspath(os.path.expanduser(str(folder or "").strip()))
    if not folder:
        return False, "Folder path is required"
    if not os.path.isdir(folder):
        if not create:
            return False, "Folder does not exist"
        try:
            os.makedirs(folder, exist_ok=True)
        except OSError as error:
            return False, f"Could not create folder: {error}"
    if folder in [os.path.abspath(x) for x in WATCHED_FOLDERS]:
        return False, "Folder is already monitored"
    with OBSERVER_LOCK:
        WATCHED_FOLDERS.append(folder)
        if ACTIVE_OBSERVER is not None and ACTIVE_EVENT_HANDLER is not None:
            try:
                watch = ACTIVE_OBSERVER.schedule(ACTIVE_EVENT_HANDLER, folder, recursive=True)
                ACTIVE_WATCHES[os.path.normcase(folder)] = watch
            except Exception as error:
                WATCHED_FOLDERS.remove(folder)
                return False, f"Could not start monitoring this folder: {error}"
        ok, message = _save_persisted_settings()
        if not ok:
            return False, message
    # Baseline files already inside the newly added folder (silent).
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in {"__pycache__", ".git", "node_modules"}]
        for name in files:
            p = os.path.join(root, name)
            if is_internal_path(p):
                continue
            if os.path.splitext(p)[1].lower() in TEMP_EXTENSIONS:
                continue
            if p not in file_registry:
                _register_file(p)
                save_snapshot(p)
    return True, f"Now monitoring: {folder}"


def _dashboard_remove_folder(folder):
    """Remove a folder from the live watchdog and persisted list."""
    global WATCHED_FOLDERS
    folder = os.path.abspath(os.path.expanduser(str(folder or "").strip()))
    protected = os.path.abspath(PROTECTED_FOLDER)
    if os.path.normcase(folder) == os.path.normcase(protected):
        return False, "The default protectedfiles folder cannot be removed."
    with OBSERVER_LOCK:
        match = next((x for x in WATCHED_FOLDERS if os.path.normcase(os.path.abspath(x)) == os.path.normcase(folder)), None)
        if match is None:
            return False, "Folder is not in the monitored list"
        WATCHED_FOLDERS.remove(match)
        watch = ACTIVE_WATCHES.pop(os.path.normcase(os.path.abspath(match)), None)
        if watch is not None and ACTIVE_OBSERVER is not None:
            try:
                ACTIVE_OBSERVER.unschedule(watch)
            except Exception:
                pass
        ok, message = _save_persisted_settings()
        if not ok:
            WATCHED_FOLDERS.append(match)
            return False, message
    return True, f"Removed from monitored list: {match}"


# ==========================================================
# DASHBOARD: EMAIL ACCOUNT SETTINGS
# ==========================================================

def _dashboard_email_settings():
    """What the dashboard form shows. The password itself is NEVER sent."""
    return {
        "sender_email": SENDER_EMAIL,
        "receiver_emails": RECEIVER_EMAILS,
        "smtp_server": SMTP_SERVER,
        "smtp_port": SMTP_PORT,
        "password_set": bool(get_sender_password()),
        "keyring_available": _secure_storage_available(),
        "auth_required": bool(_load_auth().get("password_hash")),
        "email_enabled": EMAIL_ENABLED,
    }


def _dashboard_save_email_settings(payload):
    global SENDER_EMAIL, RECEIVER_EMAILS, SMTP_SERVER, SMTP_PORT

    # If an evidence password exists, it must be typed to change where alerts go.
    if _load_auth().get("password_hash") and not _password_ok(str(payload.get("password", ""))):
        return False, "Invalid evidence password"

    sender = str(payload.get("sender_email", "")).strip().lower()
    if not _is_email(sender):
        return False, "Enter a valid sender email"

    receivers = _clean_emails(payload.get("receiver_emails"))
    if not receivers:
        return False, "Add at least one valid receiver email"

    server = str(payload.get("smtp_server") or "smtp.gmail.com").strip()

    try:
        port = int(payload.get("smtp_port") or 465)
    except (TypeError, ValueError):
        return False, "SMTP port must be a number"
    if not 1 <= port <= 65535:
        return False, "SMTP port must be between 1 and 65535"

    # Blank password = keep the one already saved FOR THIS SENDER.
    app_password = _clean_password(payload.get("app_password", ""))

    if app_password:
        ok, message = set_sender_password(sender, app_password)
        if not ok:
            return False, message
    elif not get_sender_password(sender):
        return False, f"Type the app password for {sender} (none is saved for this sender yet)"

    SENDER_EMAIL, RECEIVER_EMAILS = sender, receivers
    SMTP_SERVER, SMTP_PORT = server, port

    ok, message = _save_persisted_settings()
    if not ok:
        return False, message
    return True, "Email settings saved. Now click Send Test Email."


class SentinelDashboardHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        return

    def _token(self):
        token = self.headers.get("X-Sentinel-Token", "")
        if not token:
            token = parse_qs(urlparse(self.path).query).get("token", [""])[0]
        return token

    def _locked(self):
        """True (and a 401 is sent) when Evidence is NOT unlocked."""
        if _session_valid(self._token()):
            return False
        _dashboard_json(self, {
            "ok": False, "locked": True,
            "message": "Evidence is locked. Unlock it with the password and OTP."
        }, status=401)
        return True

    def _send_html(self):
        html_path = os.path.join(BASE_FOLDER, "sentinel_dashboard.html")
        try:
            with open(html_path, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError as error:
            self.send_error(404, f"sentinel_dashboard.html not found: {error}")

    def _send_raw(self, kind, ident):
        """Serve an image for the viewer (images only, size-limited)."""
        if kind == "vault":
            try:
                entry, data = _vault_open(ident)
            except VaultError:
                return self.send_error(404)
            ext = os.path.splitext(entry.get("name") or "")[1].lower()
            if ext not in IMAGE_TYPES or len(data) > 20 * 1024 * 1024:
                return self.send_error(404)
        else:
            target, display, original, error = _resolve_view_target(kind, ident)
            ext = os.path.splitext(display or "")[1].lower()
            if error or ext not in IMAGE_TYPES or not os.path.isfile(target):
                return self.send_error(404)
            try:
                if os.path.getsize(target) > 20 * 1024 * 1024:
                    return self.send_error(413)
                with open(target, "rb") as f:
                    data = f.read()
            except OSError:
                return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", IMAGE_TYPES[ext])
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if sentinel_login_auth.gate(self, "GET"):
            return
        path = urlparse(self.path).path

        if path in ("/", "/index.html", "/sentinel_dashboard.html"):
            return self._send_html()

        if path == "/api/status":
            rows = _dashboard_read_activity()
            activity_rows = [r for r in rows if r.get("kind") == "activity"]
            suspicious = [r for r in activity_rows if r.get("STATUS") == "SUSPICIOUS"]
            email_rows = [r for r in rows if r.get("kind") == "email"]
            snapshots = _dashboard_snapshot_items()
            quarantine = _dashboard_quarantine_items()

            # Summary only - the evidence RECORDS are served by /api/evidence (needs unlock).
            evidence = _dashboard_verify_chain()
            evidence["enabled"] = EVIDENCE_CHAIN_ENABLED
            auth_configured = bool(_load_auth().get("password_hash"))
            return _dashboard_json(self, {
                "monitor": "ACTIVE",
                "computer": PC_NAME,
                "username": USERNAME,
                "ip": LOCAL_IP,
                "watched_folders": WATCHED_FOLDERS,
                "files_monitored": len(file_registry),
                "activities": len(rows),
                "suspicious": len(suspicious),
                "critical": 0,
                "snapshots": len(snapshots),
                "quarantined": len(quarantine),
                "email_alert_entries": len(email_rows),
                "email_enabled": EMAIL_ENABLED,
                "quarantine_enabled": QUARANTINE_ENABLED,
                "evidence_enabled": EVIDENCE_CHAIN_ENABLED,
                "popup_enabled": WINDOWS_POPUP_ENABLED,
                "last_activity": activity_rows[-1] if activity_rows else None,
                "snapshot_count": len(snapshots),
                "quarantine_count": len(quarantine),
                "activity_exists": os.path.isfile(LOG_FILE),
                "evidence_exists": os.path.isfile(EVIDENCE_CHAIN_FILE),
                "auth_configured": auth_configured,
                "two_factor_enabled": auth_configured,
                "evidence": evidence,
                "settings": {
                    "watched_folders": WATCHED_FOLDERS,
                    "email_enabled": EMAIL_ENABLED,
                    "quarantine_enabled": QUARANTINE_ENABLED,
                    "quarantine_on_extension_mismatch": QUARANTINE_ON_EXTENSION_MISMATCH,
                    "evidence_chain_enabled": EVIDENCE_CHAIN_ENABLED,
                    "watch_script_file": WATCH_SCRIPT_FILE,
                    "windows_popup_enabled": WINDOWS_POPUP_ENABLED,
                },
            })

        if path == "/api/activity":
            rows = _dashboard_read_activity()
            return _dashboard_json(self, {"items": rows, "entries": rows})

        if path == "/api/files":
            return _dashboard_json(self, {
                "items": _dashboard_files(),
                "snapshots": _dashboard_snapshot_items(),
                "quarantine": _dashboard_quarantine_items(),
            })

        if path == "/api/alerts":
            rows = _dashboard_read_activity()
            alerts = [r for r in rows if r.get("kind") == "activity" and r.get("STATUS") == "SUSPICIOUS"]
            return _dashboard_json(self, {"items": list(reversed(alerts))})

        if path == "/api/snapshots":
            return _dashboard_json(self, {"folder": SNAPSHOT_FOLDER, "items": _dashboard_snapshot_items()})

        if path == "/api/quarantine":
            return _dashboard_json(self, {"folder": QUARANTINE_FOLDER, "items": _dashboard_quarantine_items()})

        if path == "/api/evidence":
            if self._locked():
                return
            return _dashboard_json(self, _dashboard_evidence())

        if path == "/api/emails":
            rows = _dashboard_read_activity()
            emails = [r for r in rows if r.get("kind") == "email"]
            return _dashboard_json(self, {"items": list(reversed(emails))})

        if path == "/api/evidence/records":
            if self._locked():
                return
            return _dashboard_json(self, {"items": _read_evidence_records()})

        if path == "/api/important":
            if self._locked():
                return
            return _dashboard_json(self, _dashboard_important())

        if path == "/api/view":
            query = parse_qs(urlparse(self.path).query)
            kind = query.get("kind", [""])[0]
            if kind == "vault" and self._locked():
                return
            return _dashboard_json(self, _dashboard_view_file(kind, query.get("id", [""])[0]))

        if path == "/api/raw":
            query = parse_qs(urlparse(self.path).query)
            kind = query.get("kind", [""])[0]
            if kind == "vault" and not _session_valid(self._token()):
                return self.send_error(401)
            return self._send_raw(kind, query.get("id", [""])[0])

        if path == "/api/auth/status":
            configured = bool(_load_auth().get("password_hash"))
            return _dashboard_json(self, {"configured": configured, "owner_email": _auth_owner_email(), "two_factor_enabled": configured})

        if path == "/api/email/settings":
            return _dashboard_json(self, _dashboard_email_settings())

        if path == "/api/settings":
            return _dashboard_json(self, {
                "watched_folders": WATCHED_FOLDERS,
                "email_enabled": EMAIL_ENABLED,
                "email_trigger_statuses": sorted(EMAIL_TRIGGER_STATUSES),
                "email_on_edit": EMAIL_ON_EDIT,
                "email_on_delete": EMAIL_ON_DELETE,
                "email_cooldown_seconds": EMAIL_COOLDOWN_SECONDS,
                "quarantine_enabled": QUARANTINE_ENABLED,
                "quarantine_on_threat_types": sorted(QUARANTINE_ON_THREAT_TYPES),
                "quarantine_on_extension_mismatch": QUARANTINE_ON_EXTENSION_MISMATCH,
                "evidence_chain_enabled": EVIDENCE_CHAIN_ENABLED,
                "watch_script_file": WATCH_SCRIPT_FILE,
                "windows_popup_enabled": WINDOWS_POPUP_ENABLED,
                "settings_file": SETTINGS_FILE,
                "debounce_seconds": DEBOUNCE_SECONDS,
                "self_write_grace_seconds": SELF_WRITE_GRACE_SECONDS,
            })

        if path.startswith("/api/"):
            return _dashboard_json(self, {"ok": False, "message": f"Unknown API route: {path}"}, status=404)
        self.send_error(404)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
            return _dashboard_json(self, {"ok": False, "message": f"Invalid request: {error}"}, status=400)

        global EMAIL_ENABLED, QUARANTINE_ENABLED, EVIDENCE_CHAIN_ENABLED
        global WATCH_SCRIPT_FILE, WINDOWS_POPUP_ENABLED, QUARANTINE_ON_EXTENSION_MISMATCH

        if sentinel_login_auth.gate(self, "POST", payload):
            return

        if path == "/api/auth/setup":
            owner_email = str(payload.get("owner_email", "")).strip().lower()
            password = str(payload.get("password", ""))
            confirm = str(payload.get("confirm", ""))
            if _load_auth().get("password_hash"):
                return _dashboard_json(self, {"ok": False, "message": "Evidence authentication is already configured. Use Change Password instead."}, status=409)
            if not _valid_owner_email(owner_email):
                return _dashboard_json(self, {"ok": False, "message": "Enter a valid owner email address"}, status=400)
            if len(password) < 8:
                return _dashboard_json(self, {"ok": False, "message": "Password must be at least 8 characters"}, status=400)
            if password != confirm:
                return _dashboard_json(self, {"ok": False, "message": "Passwords do not match"}, status=400)
            salt, digest = _password_hash(password)
            if not _save_auth({"owner_email": owner_email, "salt": salt, "password_hash": digest}):
                return _dashboard_json(self, {"ok": False, "message": "Could not save authentication settings"}, status=500)
            return _dashboard_json(self, {"ok": True, "message": "Evidence owner email and password configured. 2FA is enabled."})

        if path == "/api/auth/change-password":
            owner_email = str(payload.get("owner_email", "")).strip().lower()
            current_password = str(payload.get("current_password", ""))
            new_password = str(payload.get("new_password", ""))
            confirm = str(payload.get("confirm", ""))
            saved_email = _auth_owner_email()
            if not saved_email:
                return _dashboard_json(self, {"ok": False, "message": "Owner email is not configured. Complete Evidence setup first."}, status=400)
            if owner_email != saved_email:
                return _dashboard_json(self, {"ok": False, "message": "Owner email does not match the configured owner email"}, status=401)
            if not _password_ok(current_password):
                return _dashboard_json(self, {"ok": False, "message": "Current password is incorrect"}, status=401)
            if len(new_password) < 8:
                return _dashboard_json(self, {"ok": False, "message": "New password must be at least 8 characters"}, status=400)
            if new_password != confirm:
                return _dashboard_json(self, {"ok": False, "message": "New passwords do not match"}, status=400)
            salt, digest = _password_hash(new_password)
            if not _save_auth({"owner_email": saved_email, "salt": salt, "password_hash": digest}):
                return _dashboard_json(self, {"ok": False, "message": "Could not save the new password"}, status=500)
            with _auth_lock:
                _sessions.clear()    # everyone has to unlock again
            return _dashboard_json(self, {"ok": True, "message": "Evidence password changed successfully."})

        if path == "/api/evidence/verify":
            if self._locked():
                return
            if not _password_ok(str(payload.get("password", ""))):
                return _dashboard_json(self, {"ok": False, "message": "Invalid evidence password"}, status=401)
            result = _dashboard_verify_chain()
            return _dashboard_json(self, {"ok": result["verified"], "message": result["reason"], "evidence": result}, status=200 if result["verified"] else 409)

        if path == "/api/auth/request-otp":
            if not _password_ok(str(payload.get("password", ""))):
                return _dashboard_json(self, {"ok": False, "message": "Invalid evidence password"}, status=401)
            owner_email = _auth_owner_email()
            if not owner_email:
                return _dashboard_json(self, {"ok": False, "message": "Owner email is not configured. Complete Evidence setup first."}, status=400)
            code = f"{secrets.randbelow(1000000):06d}"
            with _auth_lock:
                _pending_otp["code"] = code
                _pending_otp["expires"] = time.time() + OTP_EXPIRY_SECONDS
                _pending_otp["attempts"] = 0
            ok, message = _send_otp_email(code, owner_email)
            if not ok:
                return _dashboard_json(self, {"ok": False, "message": message}, status=503)
            return _dashboard_json(self, {"ok": True, "otp_required": True, "message": message})

        if path == "/api/auth/verify-otp":
            otp = str(payload.get("otp", "")).strip()
            valid = False
            with _auth_lock:
                code = _pending_otp["code"]
                if code and time.time() <= _pending_otp["expires"]:
                    _pending_otp["attempts"] += 1
                    valid = secrets.compare_digest(otp, code)
                    if valid or _pending_otp["attempts"] >= OTP_MAX_ATTEMPTS:
                        # single use, and cancelled after too many wrong guesses
                        _pending_otp["code"] = None
                        _pending_otp["expires"] = 0.0
                        _pending_otp["attempts"] = 0
            if not valid:
                return _dashboard_json(self, {"authenticated": False, "message": "Invalid or expired OTP"}, status=401)
            return _dashboard_json(self, {
                "authenticated": True,
                "token": _session_create(),
                "message": "Evidence access authenticated"
            })

        if path == "/api/auth/lock":
            _session_end(self._token())
            return _dashboard_json(self, {"ok": True, "message": "Evidence locked"})

        if path == "/api/open":
            ok, message = _dashboard_open_path(payload.get("path"))
            return _dashboard_json(self, {"ok": ok, "message": message}, status=200 if ok else 400)

        if path == "/api/restore":
            restore_type = str(payload.get("type", "")).lower()
            name = os.path.basename(str(payload.get("name") or payload.get("path") or ""))
            if restore_type == "quarantine":
                ok, message = _dashboard_restore_quarantine(name)
            elif restore_type == "snapshot":
                ok, message = _dashboard_restore_snapshot(name)
            else:
                ok, message = False, "Unknown restore type"
            return _dashboard_json(self, {"ok": ok, "message": message}, status=200 if ok else 400)

        if path == "/api/settings":
            changed = []
            mapping = {
                "email_enabled": "EMAIL_ENABLED",
                "quarantine_enabled": "QUARANTINE_ENABLED",
                "quarantine_on_extension_mismatch": "QUARANTINE_ON_EXTENSION_MISMATCH",
                "evidence_chain_enabled": "EVIDENCE_CHAIN_ENABLED",
                "watch_script_file": "WATCH_SCRIPT_FILE",
                "windows_popup_enabled": "WINDOWS_POPUP_ENABLED",
            }
            for key, target in mapping.items():
                if key in payload:
                    if not isinstance(payload[key], bool):
                        return _dashboard_json(self, {"ok": False, "message": f"{key} must be true or false"}, status=400)
                    globals()[target] = payload[key]
                    changed.append(key)

            if "watch_script_file" in payload:
                script_path = os.path.normcase(os.path.abspath(__file__))
                if WATCH_SCRIPT_FILE:
                    TAMPER_WATCH_FILES.add(script_path)
                else:
                    TAMPER_WATCH_FILES.discard(script_path)

            ok, message = _save_persisted_settings()
            if not ok:
                return _dashboard_json(self, {"ok": False, "message": message}, status=500)
            return _dashboard_json(self, {"ok": True, "message": "Settings updated", "changed": changed})

        if path == "/api/email/settings":
            ok, message = _dashboard_save_email_settings(payload)
            return _dashboard_json(self, {"ok": ok, "message": message}, status=200 if ok else 400)

        if path == "/api/email/test":
            try:
                used_port = _smtp_send(
                    f"Sentinel test email from {PC_NAME}",
                    "This is a test message from your Sentinel File Access Monitoring System.\n"
                    "If you can read this, email alerts are working.",
                    list(RECEIVER_EMAILS),
                )
                return _dashboard_json(self, {
                    "ok": True,
                    "message": f"Test email sent to {', '.join(RECEIVER_EMAILS)} (port {used_port}). Check Inbox and Spam."
                })
            except Exception as error:
                return _dashboard_json(self, {
                    "ok": False,
                    "message": f"Test failed: {explain_email_error(error)}"
                }, status=502)

        if path in ("/api/folders/add", "/api/settings/add-folder"):
            folder_value = payload.get("folder", payload.get("path"))
            ok, message = _dashboard_add_folder(folder_value, bool(payload.get("create")))
            return _dashboard_json(self, {"ok": ok, "message": message}, status=200 if ok else 400)

        if path in ("/api/folders/remove", "/api/settings/remove-folder"):
            folder_value = payload.get("folder", payload.get("path"))
            ok, message = _dashboard_remove_folder(folder_value)
            return _dashboard_json(self, {"ok": ok, "message": message}, status=200 if ok else 400)

        if path == "/api/browse":
            try:
                import tkinter as tk
                from tkinter import filedialog
                root = tk.Tk()
                root.withdraw()
                root.attributes("-topmost", True)
                selected = filedialog.askdirectory(title="Select folder to monitor")
                root.destroy()
                return _dashboard_json(self, {"path": selected or ""})
            except Exception as error:
                return _dashboard_json(self, {"path": "", "message": f"Folder picker unavailable: {error}"}, status=500)

        if path == "/api/important/add":
            # Needs the evidence password (typed each time). Works from the Files tab too.
            ok, message = _dashboard_add_important(payload.get("path"), str(payload.get("password", "")))
            return _dashboard_json(self, {"ok": ok, "message": message}, status=200 if ok else 400)

        if path == "/api/important/restore":
            if self._locked():
                return
            ok, message = _dashboard_restore_important(payload.get("id"))
            return _dashboard_json(self, {"ok": ok, "message": message}, status=200 if ok else 400)

        if path == "/api/important/remove":
            if self._locked():
                return
            ok, message = _dashboard_remove_important(payload.get("id"), str(payload.get("password", "")))
            return _dashboard_json(self, {"ok": ok, "message": message}, status=200 if ok else 400)

        if path == "/api/browse-file":
            try:
                import tkinter as tk
                from tkinter import filedialog
                root = tk.Tk()
                root.withdraw()
                root.attributes("-topmost", True)
                selected = filedialog.askopenfilename(title="Select an important file")
                root.destroy()
                return _dashboard_json(self, {"path": selected or ""})
            except Exception as error:
                return _dashboard_json(self, {"path": "", "message": f"File picker unavailable: {error}"}, status=500)

        if path == "/api/quarantine/restore":
            ok, message = _dashboard_restore_quarantine(payload.get("name"))
            return _dashboard_json(self, {"ok": ok, "message": message}, status=200 if ok else 400)

        if path == "/api/snapshots/restore":
            ok, message = _dashboard_restore_snapshot(payload.get("name"))
            return _dashboard_json(self, {"ok": ok, "message": message}, status=200 if ok else 400)

        if path.startswith("/api/"):
            return _dashboard_json(self, {"ok": False, "message": f"Unknown API route: {path}"}, status=404)
        self.send_error(404)


def start_sentinel_dashboard():
    def _serve():
        try:
            server = ThreadingHTTPServer((DASHBOARD_HOST, DASHBOARD_PORT), SentinelDashboardHandler)
            url = f"http://{DASHBOARD_HOST}:{DASHBOARD_PORT}"
            print(f"Sentinel Dashboard     : {url}")
            try:
                import webbrowser
                threading.Timer(1.5, lambda: webbrowser.open(url)).start()
            except Exception:
                pass
            server.serve_forever()
        except OSError as error:
            print(f"Dashboard server error  : {error}")
            print(f"  -> Port {DASHBOARD_PORT} is already in use. Close app.py / any old Sentinel window, then run file_monitor.py again.")
        except Exception as error:
            print(f"Dashboard server error  : {error}")

    thread = threading.Thread(target=_serve, name="SentinelDashboard", daemon=True)
    thread.start()
    return thread


# ==========================================================
# START MONITOR
# ==========================================================

def main():

    event_handler = FileMonitor()

    global ACTIVE_OBSERVER, ACTIVE_EVENT_HANDLER

    observer = Observer()
    ACTIVE_OBSERVER = observer
    ACTIVE_EVENT_HANDLER = event_handler

    for folder in WATCHED_FOLDERS:

        if not os.path.isdir(folder):
            print(f"WARNING: watched folder not found, skipping: {folder}")
            continue

        watch = observer.schedule(event_handler, folder, recursive=True)
        ACTIVE_WATCHES[os.path.normcase(os.path.abspath(folder))] = watch

    # Watch the monitor's own files (non-recursive, BASE_FOLDER top level only).
    tamper_handler = TamperWatcher()
    observer.schedule(tamper_handler, BASE_FOLDER, recursive=False)

    # Hide the vault folder and upgrade any old (copy-based) important files.
    _set_hidden(VAULT_FOLDER, True)
    _migrate_legacy_important()

    # Known-good baselines BEFORE the tamper watcher goes live.
    _set_append_baseline("log", LOG_FILE)
    _set_append_baseline("evidence", EVIDENCE_CHAIN_FILE)
    if os.path.isfile(REGISTRY_FILE):
        _self_write_signature["registry"] = compute_file_hash(REGISTRY_FILE)

    # Observer is NOT started yet: startup writes would otherwise be seen as events.

    print()
    print("==========================================")
    print("       FILE ACCESS MONITORING SYSTEM")
    print("==========================================")
    print(f"Computer : {PC_NAME}")
    print(f"User     : {USERNAME}")
    print(f"IP       : {LOCAL_IP}")
    print()
    print("Watched folders:")
    for folder in WATCHED_FOLDERS:
        print(f"  - {folder}")
    print("Quarantine folder:")
    print(QUARANTINE_FOLDER)
    print("Activity log file (exact path):")
    print(LOG_FILE)
    print("------------------------------------------")

    # --------------------------------------------------
    # STARTUP SELF-TEST: prove the log file is writable
    # --------------------------------------------------
    try:
        startup_entry = (
            f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] "
            f"MONITOR STARTED | LOG_FILE={LOG_FILE}\n"
        )
        _append_activity_line(startup_entry)
        print("Log write self-test         : SUCCESS (line written above)")
    except Exception as error:
        print(f"Log write self-test         : FAILED -> {error}")
        print("!! Fix this before testing file events - the log cannot be written to.")

    # Silent baseline of existing files (+ report offline changes/deletions).
    baseline_existing_files(event_handler)

    hidden_findings = scan_existing_hidden_files()

    print("Hidden File Scanner                : ON")
    print(f"Existing hidden files found        : {len(hidden_findings)}")
    if hidden_findings:
        for hidden_path in hidden_findings[:10]:
            print(f"  - {hidden_path}")
        if len(hidden_findings) > 10:
            print(f"  ...and {len(hidden_findings) - 10} more")

    print("------------------------------------------")
    print("Create / Modify / Delete / Rename : ON")
    print("Touch-only (no content change)    : IGNORED")
    print("Sentinel's own files              : IGNORED")
    print("Original Format Tracking          : ON")
    print("Current Format Detection          : ON")
    print("Suspicious File Detection         : ON")
    print("Malware Test Detection            : ON")
    print("Temporary File Filtering          : ON")
    print("Important Files Vault             : ON (encrypted + hidden, needs password + OTP)")
    print(f"Windows Popup                     : {'ON' if WINDOWS_POPUP_ENABLED else 'OFF'}")
    print(f"Email Alerts                      : {'ON' if EMAIL_ENABLED else 'OFF'}")
    if EMAIL_ENABLED:
        email_ready = bool(SENDER_EMAIL and RECEIVER_EMAILS and get_sender_password())
        if email_ready:
            print(f"  Sender / Receivers / Port       : {SENDER_EMAIL} -> {', '.join(RECEIVER_EMAILS)} (port {SMTP_PORT})")
            print(f"  Emails sent on                  : suspicious activity"
                  f"{', real edits' if EMAIL_ON_EDIT else ''}{', deletions' if EMAIL_ON_DELETE else ''}")
        else:
            print("  -> Email is not set up yet: open the dashboard -> Settings -> Email Account Settings")
    print(f"Quarantine Mode                   : {'ON' if QUARANTINE_ENABLED else 'OFF'}")
    print(f"Script File Tamper Watch          : {'ON' if WATCH_SCRIPT_FILE else 'OFF'}")
    print("Activity Log                      : ON (append-only tamper check)")
    print("------------------------------------------")

    # Hidden files that already exist are reported ONCE (remembered in the
    # registry), not on every restart.
    for hidden_path in hidden_findings:
        if not file_registry.get(hidden_path, {}).get("hidden_alerted"):
            try:
                event_handler.process_event("HIDDEN_SCAN", hidden_path)
            except Exception as error:
                print(f"Hidden scan alert error: {error}")

    # All startup writes done: final known-good baselines, then go live.
    with _self_write_lock:
        _set_append_baseline("log", LOG_FILE)
        _set_append_baseline("evidence", EVIDENCE_CHAIN_FILE)
        if os.path.isfile(REGISTRY_FILE):
            _self_write_signature["registry"] = compute_file_hash(REGISTRY_FILE)

    observer.start()
    start_important_guard()
    start_hidden_watcher(event_handler)
    start_sentinel_dashboard()
    print("Monitoring started...")
    print("Press CTRL+C to stop.")
    print("==========================================")

    try:
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nStopping monitoring...")
        observer.stop()

    observer.join()

    print("Monitoring stopped.")


if __name__ == "__main__":
    main()