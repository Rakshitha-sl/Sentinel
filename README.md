# SENTINEL – File Access Monitoring System

Sentinel watches chosen folders on a Windows PC in real time, detects suspicious file activity, keeps tamper-evident evidence, and shows everything in a live web dashboard.

> Author: Rakshitha S L · Computer Science and Engineering

## Features

- **Real-time monitoring** – create, modify, delete and rename events in one or more folders
- **Threat detection** – EICAR test signature, risky file types, hidden files, silent extension changes
- **Touch ≠ edit** – SHA-256 hashes show whether the content really changed; identical saves are ignored
- **Line-level diff** – shows which lines of a text file were added, removed or changed
- **Snapshots** – byte-exact copy of a file before every edit, restorable from the dashboard
- **Quarantine** – malware test files are isolated automatically and can be restored
- **Important files** – mark a file important: it is copied to a read-only evidence vault, guarded every 2 seconds and auto-restored if edited or deleted
- **Hidden files** – reported once when first seen hidden (also at startup and when a file is hidden later), then again only if the content changes
- **Evidence** – every log line is added to a SHA-256 hash chain; access needs a password plus an email OTP
- **Alerts** – Windows pop-up notifications and Gmail email alerts
- **Tamper detection** – alerts if the log, chain, registry or the script itself is edited or deleted

## Project structure

```
file_monitor.py            Monitor + dashboard web server (run this)
sentinel_dashboard.html    Dashboard (served by file_monitor.py)
protectedfiles/            Default watched folder
quarantine/                Quarantined files
snapshots/                 File snapshots
activity_log.txt           Append-only activity log
evidence_chain.log         Hash chain of the log
evidence_records.log       Independent copy of the log for the Evidence tab
file_registry.json         Known files, hashes and original extensions
sentinel_settings.json     Settings saved from the dashboard
sentinel_auth.json         Evidence owner email + salted password hash
```

## Requirements

- Windows 10/11 and Python 3.9+
- Packages: `pip install watchdog winotify`
- A Gmail account with an **App Password** (for email alerts and the OTP)

## Setup and run

1. Put `file_monitor.py` and `sentinel_dashboard.html` in the same folder.
2. In `file_monitor.py`, set `RECEIVER_EMAILS` to your address and change `EVIDENCE_CHAIN_SALT` to your own secret. **Never change the salt later**, or old evidence will no longer verify.
3. Set the sender account (PowerShell):
   ```powershell
   $env:MONITOR_EMAIL_SENDER="yourbot@gmail.com"
   $env:MONITOR_EMAIL_PASSWORD="your16charapppassword"
   ```
4. Run `python file_monitor.py`. The dashboard opens at `http://127.0.0.1:8765`.
5. Test it: save a text file in `protectedfiles/`, edit it, rename it, delete it.
6. Stop with `Ctrl+C`. Stop the monitor before editing `file_monitor.py`, otherwise the tamper alert fires.

## Dashboard tabs

| Tab | What it does |
|---|---|
| Dashboard | Stat cards, 7-day trend, recent alerts, system status, monitored folders |
| Files | Every monitored file with size, SHA-256, original vs current format |
| Alerts | Security alerts filtered by High / Medium / Critical |
| Activity Log | Search, filter, auto-refresh, export as CSV / JSON / TXT |
| Snapshots | Versions saved before edits, with Open and Restore |
| Quarantine | Isolated files, with View and Restore |
| Evidence | Password + email OTP; two parts: Active Logs (hash-chain verification, records) and Important Files (vault, status, remove) |
| Email Alerts | History of sent and failed emails |
| Settings | Toggles, add / remove monitored folders |

## Evidence access

- First visit to the Evidence tab: enter the owner email and a password (8+ characters).
- Later: password, then the 6-digit OTP sent to the owner email (valid 5 minutes).
- Forgot the password: stop the monitor, delete `sentinel_auth.json`, start again and set a new one. Your logs are not affected.

## Troubleshooting

- **Email fails ("Connection unexpectedly closed")** – use a real Gmail address and an App Password; check that port 465 is not blocked.
- **Chain "NOT verified"** – the log and chain were reset or edited separately. With the monitor stopped, move `activity_log.txt`, `evidence_chain.log`, `evidence_records.log` and `file_registry.json` to a backup folder, then start again.
- **Many fake alerts** – watch only the folders you want protected (not the Sentinel folder itself, Downloads or system folders). Sentinel already ignores its own files.
- **Port 8765 in use** – close any old Sentinel window and run again.

## Notes

- Windows only (uses Windows notifications and file attributes).
- The dashboard listens on `127.0.0.1` only and is not reachable from other computers.
- Do not edit `activity_log.txt` or `evidence_chain.log` by hand; that is treated as tampering.