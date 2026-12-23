"""
Sentinel - Email connection tester
Run:  python email_test.py
It tries Gmail on both common ways (SSL 465 and STARTTLS 587),
and tells you exactly why the connection failed.
"""
import smtplib
import ssl
import socket
import getpass
from email.message import EmailMessage

HOST = "smtp.gmail.com"   # change if you use Outlook (smtp.office365.com) or Yahoo (smtp.mail.yahoo.com)


def build_message(sender, receiver):
    msg = EmailMessage()
    msg["Subject"] = "Sentinel test email"
    msg["From"] = sender
    msg["To"] = receiver
    msg.set_content("This is a test email from Sentinel File Access Monitoring System.")
    return msg


def explain(err):
    text = str(err)
    if isinstance(err, smtplib.SMTPAuthenticationError) or "535" in text or "534" in text:
        return ("LOGIN REJECTED. You are most likely using your normal Gmail password.\n"
                "   Fix: turn on 2-Step Verification, then create an App Password\n"
                "   (Google Account > Security > App passwords) and use that 16-letter code.\n"
                "   Type it WITHOUT spaces.")
    if isinstance(err, (socket.timeout, TimeoutError)):
        return ("TIMEOUT. Your network, college Wi-Fi, firewall or antivirus is blocking this port.\n"
                "   Fix: try a mobile hotspot, or allow Python in the firewall/antivirus.")
    if isinstance(err, socket.gaierror):
        return "NO INTERNET / DNS problem. Check your connection."
    if isinstance(err, ssl.SSLError) or "CERTIFICATE" in text.upper():
        return ("SSL problem. Antivirus 'HTTPS/email scanning' often causes this.\n"
                "   Fix: turn off email/SSL scanning in your antivirus, or try the other port.")
    if isinstance(err, ConnectionRefusedError):
        return "CONNECTION REFUSED. The port is blocked. Try the other method or another network."
    if isinstance(err, smtplib.SMTPRecipientsRefused):
        return "RECEIVER address was rejected. Check the receiver email for typos."
    return "Other error. Copy the full message above and send it to me."


def try_ssl_465(sender, password, receiver):
    ctx = ssl.create_default_context()
    with smtplib.SMTP_SSL(HOST, 465, context=ctx, timeout=20) as s:
        s.login(sender, password)
        s.send_message(build_message(sender, receiver))


def try_starttls_587(sender, password, receiver):
    ctx = ssl.create_default_context()
    with smtplib.SMTP(HOST, 587, timeout=20) as s:
        s.ehlo()
        s.starttls(context=ctx)
        s.ehlo()
        s.login(sender, password)
        s.send_message(build_message(sender, receiver))


def main():
    sender = input("Sender email (the one that sends alerts): ").strip()
    password = getpass.getpass("App password (typing is hidden, no spaces): ").replace(" ", "")
    receiver = input("Receiver email: ").strip()

    for name, fn in (("SSL on port 465", try_ssl_465),
                     ("STARTTLS on port 587", try_starttls_587)):
        print(f"\n--- Trying {name} ---")
        try:
            fn(sender, password, receiver)
            print(f"SUCCESS with {name}. Check the receiver inbox (and Spam folder).")
            print(f"Use this method in Sentinel: {name}")
            return
        except Exception as e:
            print(f"FAILED: {type(e).__name__}: {e}")
            print("   ->", explain(e))

    print("\nBoth methods failed. Send me the messages above and I will fix it.")


if __name__ == "__main__":
    main()
    