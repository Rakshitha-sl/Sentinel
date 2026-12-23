"""
Adds HTTPS alert delivery (ntfy / Resend / Brevo) to your Sentinel file_monitor.py
so alerts are no longer blocked by Quick Heal (which cuts Gmail SMTP ports 465/587).

HOW TO USE
  1. Stop Sentinel (press CTRL+C in its window).
  2. Put this file in the SAME folder as file_monitor.py.
  3. Run:   python apply_alert_patch.py
  4. Start Sentinel again:   python file_monitor.py

A backup is saved as file_monitor.py.bak_before_alert_patch
"""
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "file_monitor.py")

NEW_BLOCK = '''# ==========================================================
# ALERT DELIVERY  (HTTPS channels first, Gmail SMTP as fallback)
# ==========================================================
# Antivirus (e.g. Quick Heal) or the network often cuts Gmail SMTP ports
# 465/587 ("connection unexpectedly closed"). HTTPS (port 443) is not blocked,
# so every channel that is configured below is used. Set them with setx and
# then open a NEW terminal:
#   NTFY_TOPIC      phone push via ntfy.sh   setx NTFY_TOPIC "your-long-random-topic"
#   RESEND_API_KEY  email via resend.com     setx RESEND_API_KEY "re_..."
#   BREVO_API_KEY   email via brevo.com      setx BREVO_API_KEY "xkeysib-..."
# If none is set, the old Gmail SMTP method is used.

def _http_post_json(url, payload, headers=None):
    request_headers = {"Content-Type": "application/json", "User-Agent": "Sentinel/1.0"}
    request_headers.update(headers or {})
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers=request_headers, method="POST"
    )
    host = urlparse(url).netloc
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            response.read()
    except urllib.error.HTTPError as error:
        try:
            detail = error.read().decode("utf-8", "replace")[:300]
        except Exception:
            detail = ""
        raise RuntimeError(f"{host} replied HTTP {error.code}: {detail}")
    except urllib.error.URLError as error:
        raise RuntimeError(f"Could not reach {host}: {error.reason}")


def _alert_channels():
    channels = []
    if os.environ.get("BREVO_API_KEY"):
        channels.append("Brevo email")
    if os.environ.get("RESEND_API_KEY"):
        channels.append("Resend email")
    if os.environ.get("NTFY_TOPIC"):
        channels.append("ntfy phone push")
    return channels


def _alert_channels_configured():
    return bool(_alert_channels())


def _clean_recipients(recipients):
    return [r for r in dict.fromkeys(str(x).strip() for x in recipients or []) if r]


def _send_via_ntfy(subject, body):
    topic = os.environ.get("NTFY_TOPIC", "").strip()
    server = os.environ.get("NTFY_SERVER", "https://ntfy.sh").rstrip("/")
    _http_post_json(server, {
        "topic": topic,
        "title": subject,
        "message": body[:3500],
        "priority": 4,
        "tags": ["warning"],
    })


def _send_via_resend(subject, body, recipients):
    recipients = _clean_recipients(recipients)
    if not recipients:
        raise RuntimeError("Resend needs at least one receiver email (Settings)")
    _http_post_json(
        "https://api.resend.com/emails",
        {
            "from": os.environ.get("RESEND_FROM", "Sentinel <onboarding@resend.dev>"),
            "to": recipients,
            "subject": subject,
            "text": body,
        },
        {"Authorization": "Bearer " + os.environ.get("RESEND_API_KEY", "")},
    )


def _send_via_brevo(subject, body, recipients):
    recipients = _clean_recipients(recipients)
    if not SENDER_EMAIL or not recipients:
        raise RuntimeError("Brevo needs the sender email and at least one receiver email (Settings)")
    _http_post_json(
        "https://api.brevo.com/v3/smtp/email",
        {
            "sender": {"email": SENDER_EMAIL},
            "to": [{"email": r} for r in recipients],
            "subject": subject,
            "textContent": body,
        },
        {"api-key": os.environ.get("BREVO_API_KEY", "")},
    )


def _gmail_smtp_send(subject, body, recipients):
    """Original Gmail SMTP sender (used only when no HTTPS channel is set)."""
    password = get_sender_password()

    if not SENDER_EMAIL or not password or not recipients:
        raise RuntimeError(
            "Email is not configured. Set NTFY_TOPIC (or RESEND_API_KEY / BREVO_API_KEY), "
            "or fill sender email, app password and receiver emails in Dashboard -> Settings."
        )

    message = MIMEMultipart()
    message["From"] = SENDER_EMAIL
    message["To"] = ", ".join(recipients)
    message["Subject"] = subject
    message.attach(MIMEText(body, "plain"))

    context = ssl.create_default_context()

    if SMTP_PORT == 465:
        with smtplib.SMTP_SSL(SMTP_SERVER, SMTP_PORT, context=context, timeout=20) as server:
            server.login(SENDER_EMAIL, password)
            server.sendmail(SENDER_EMAIL, recipients, message.as_string())
    else:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=20) as server:
            server.starttls(context=context)
            server.login(SENDER_EMAIL, password)
            server.sendmail(SENDER_EMAIL, recipients, message.as_string())


def _smtp_send(subject, body, recipients):
    """Send one alert. Returns the name of the channel(s) used. Raises an error
    if every channel fails, so the dashboard's Test button shows exactly why."""
    if not _alert_channels_configured():
        _gmail_smtp_send(subject, body, recipients)
        return "Gmail SMTP"

    sent, errors = [], []
    attempts = []
    if os.environ.get("BREVO_API_KEY"):
        attempts.append(("Brevo email", lambda: _send_via_brevo(subject, body, recipients)))
    if os.environ.get("RESEND_API_KEY"):
        attempts.append(("Resend email", lambda: _send_via_resend(subject, body, recipients)))
    if os.environ.get("NTFY_TOPIC"):
        attempts.append(("ntfy phone push", lambda: _send_via_ntfy(subject, body)))

    for name, action in attempts:
        try:
            action()
            sent.append(name)
        except Exception as error:
            errors.append(f"{name}: {error}")

    if not sent:
        raise RuntimeError(" | ".join(errors))
    if errors:
        print("Alert channel warning: " + " | ".join(errors))
    return ", ".join(sent)

'''


def main():
    if not os.path.isfile(TARGET):
        print(f"ERROR: cannot find {TARGET}")
        print("Put apply_alert_patch.py in the same folder as file_monitor.py.")
        return 1

    raw = open(TARGET, "rb").read().decode("utf-8")
    crlf = "\r\n" in raw
    text = raw.replace("\r\n", "\n")

    if "_send_via_ntfy" in text:
        print("Already patched. Nothing to do.")
        return 0

    # 1) imports
    if "import urllib.request" not in text:
        if "\nimport stat\n" not in text:
            print("ERROR: could not find the import section (expected 'import stat').")
            return 1
        text = text.replace("\nimport stat\n", "\nimport stat\nimport urllib.request\nimport urllib.error\n", 1)

    # 2) replace _smtp_send(...) with the new delivery block
    pattern = re.compile(
        r"def _smtp_send\(subject, body, recipients\):.*?(?=\ndef send_email_alert\()",
        re.DOTALL,
    )
    if not pattern.search(text):
        print("ERROR: could not find the _smtp_send function. File left unchanged.")
        return 1
    text = pattern.sub(lambda m: NEW_BLOCK, text, count=1)

    # 3) dashboard Test button: show which channel worked (optional)
    old = '                _smtp_send(\n                    f"Sentinel test email from {PC_NAME}",'
    new = '                channel = _smtp_send(\n                    f"Sentinel test email from {PC_NAME}",'
    old_msg = '''{"ok": True, "message": f"Test email sent to {', '.join(RECEIVER_EMAILS)}"}'''
    new_msg = '''{"ok": True, "message": f"Test alert sent via: {channel}"}'''
    if old in text and old_msg in text:
        text = text.replace(old, new, 1).replace(old_msg, new_msg, 1)
    else:
        print("Note: test-button message not changed (code differs). Everything else is fine.")

    # 4) startup hint (optional)
    old_hint = "if EMAIL_ENABLED and not (SENDER_EMAIL and RECEIVER_EMAILS and get_sender_password()):"
    new_hint = "if EMAIL_ENABLED and not _alert_channels_configured() and not (SENDER_EMAIL and RECEIVER_EMAILS and get_sender_password()):"
    if old_hint in text:
        text = text.replace(old_hint, new_hint, 1)
    old_print = '    print(f"Email Alerts                      : {\'ON\' if EMAIL_ENABLED else \'OFF\'}")'
    new_print = old_print + '\n    print(f"Alert channels                    : {\', \'.join(_alert_channels()) or \'Gmail SMTP only\'}")'
    if old_print in text:
        text = text.replace(old_print, new_print, 1)

    try:
        compile(text, TARGET, "exec")
    except SyntaxError as error:
        print(f"ERROR: patched code did not compile ({error}). File left unchanged.")
        return 1

    backup = TARGET + ".bak_before_alert_patch"
    shutil.copy2(TARGET, backup)
    out = text.replace("\n", "\r\n") if crlf else text
    with open(TARGET, "wb") as f:
        f.write(out.encode("utf-8"))

    print("DONE. file_monitor.py updated.")
    print(f"Backup saved: {backup}")
    print("Next: start Sentinel with  python file_monitor.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())