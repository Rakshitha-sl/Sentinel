# SENTINEL – File Access Monitoring System

Sentinel watches chosen folders on a Windows PC in real time, detects suspicious file activity, keeps tamper-evident evidence, and shows everything in a live web dashboard.

> Author: Rakshitha S L · Computer Science and Engineering

## Features

- **Real-time monitoring** – create, modify, delete and rename events in one or more folders
- **Threat detection** – EICAR test signature, risky file types, hidden files, silent extension changes
- **Touch ≠ edit** – SHA-256 hashes show whether the content really changed; identical saves are ignored
- **Line-level diff** – shows which lines of a text file were added, removed or changed
- **Snapshots** – byte-exact copy of a file before every edit or deletion, restorable from the dashboard
- **Quarantine** – malware test files are isolated automatically and can be restored
- **Important files** – moved into a hidden, encrypted vault; view, restore or remove them after unlocking
- **Hidden files** – reported when first seen hidden, then again only if the content changes
- **Face login** – registered face with a liveness check, plus a Login Registry
- **Evidence** – log lines are added to a SHA-256 hash chain; access needs a password and an email OTP
- **Alerts** – Windows pop-up notifications and Gmail email alerts
- **Tamper detection** – alerts if the log, chain, registry or script is edited or deleted

## Project structure

```
file_monitor.py            Monitor + dashboard web server (run this)
sentinel_dashboard.html    Dashboard
sentinel_login.html        Login page
sentinel_login_auth.py     Login and face verification
verify_evidence.py         Evidence verification script
```

Logs, snapshots, the vault, keys, face images and settings are created locally and are not included in this repository.

## Requirements

- Windows 10/11 and Python 3.9+
- Packages: `pip install watchdog winotify` (install any other package Python reports as missing)
- A Gmail account with an **App Password** (for email alerts and the OTP)

## Setup and run

1. Keep all project files in the same folder.
2. Set the alert receiver email from the dashboard **Settings** tab.
3. Set the sender account (PowerShell):
   ```powershell
   $env:MONITOR_EMAIL_SENDER="yourbot@gmail.com"
   $env:MONITOR_EMAIL_PASSWORD="your16charapppassword"
   ```
4. Run `python file_monitor.py` and open `http://127.0.0.1:8765`.
5. Test it: save a text file in `protectedfiles/`, edit it, rename it, delete it.
6. Stop with `Ctrl+C`. Stop the monitor before editing `file_monitor.py`, otherwise the tamper alert fires.

## Dashboard tabs

| Tab | What it does |
|---|---|
| Dashboard | Stat cards, trend, recent alerts, system status, monitored folders |
| Files | Monitored files with size, SHA-256 and format |
| Alerts | Security alerts filtered by severity |
| Activity Log | Search, filter and export as CSV / JSON / TXT |
| Snapshots | Earlier versions, with View and Restore |
| Quarantine | Isolated files, with View and Restore |
| Evidence | Password + OTP; hash-chain verification and Important Files |
| Email Alerts | History of sent and failed emails |
| Login Registry | Login time, user and captured image |
| Settings | Toggles, email settings and monitored folders |

## Evidence access

- First visit: enter the owner email and a password (8+ characters).
- Later: password, then the 6-digit OTP sent to the owner email (valid for 1 minute).

## Troubleshooting

- **Email fails** – check the Gmail address, App Password and internet connection.
- **Chain "NOT verified"** – the log or chain was reset or edited separately.
- **Many fake alerts** – watch only the folders you want protected.
- **Port 8765 in use** – close any old Sentinel window and run again.

## Notes

- Windows only.
- The dashboard listens on `127.0.0.1` only.
- Do not edit `activity_log.txt` or `evidence_chain.log` by hand; that is treated as tampering.