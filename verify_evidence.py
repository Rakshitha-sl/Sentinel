"""
verify_evidence.py

Password-gated integrity check for activity_log.txt, using the
tamper-evident hash chain built by file_monitor.py (evidence_chain.log).

How it works:
    Every time file_monitor.py writes a line to activity_log.txt, it
    also appends a hash to evidence_chain.log. Each hash is built from:
        SHA256(previous_hash + SALT + this_log_line)

    That means each entry's hash depends on EVERY entry before it. If
    anyone edits, deletes, or reorders a line in activity_log.txt after
    the fact, recomputing the chain from scratch will no longer match
    what's stored in evidence_chain.log — and this script will tell you
    exactly which entry stopped matching.

Run:
    python verify_evidence.py

You'll be prompted for the access password before anything is checked.
"""

import os
import hashlib
import getpass

BASE_FOLDER = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_FOLDER, "activity_log.txt")
EVIDENCE_CHAIN_FILE = os.path.join(BASE_FOLDER, "evidence_chain.log")

# Must match EVIDENCE_CHAIN_SALT in file_monitor.py exactly.
EVIDENCE_CHAIN_SALT = "change-this-to-your-own-secret-CHANGE-ME"

GENESIS_HASH = "GENESIS"

# Store only the SHA-256 hash of your password here, never the password
# itself. Generate a new one for your own password with:
#   python -c "import hashlib; print(hashlib.sha256(b'yourpassword').hexdigest())"
# Default below corresponds to the password: "changeme"
ACCESS_PASSWORD_HASH = (
    "057ba03d6c44104863dc7361fe4578965d1887360f90a0895882e58a6248fc86"
)


def check_password():

    entered = getpass.getpass("Enter evidence access password: ")

    entered_hash = hashlib.sha256(entered.encode("utf-8")).hexdigest()

    if entered_hash != ACCESS_PASSWORD_HASH:
        print("Access denied — incorrect password.")
        return False

    return True


def verify_chain():

    if not os.path.exists(LOG_FILE):
        print(f"No log file found at: {LOG_FILE}")
        return

    if not os.path.exists(EVIDENCE_CHAIN_FILE):
        print(f"No evidence chain found at: {EVIDENCE_CHAIN_FILE}")
        return

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        log_lines = [line.rstrip("\n") for line in f if line.strip()]

    with open(EVIDENCE_CHAIN_FILE, "r", encoding="utf-8") as f:
        stored_hashes = [line.strip() for line in f if line.strip()]

    if len(log_lines) != len(stored_hashes):
        print("MISMATCH IN ENTRY COUNT — possible tampering.")
        print(f"  activity_log.txt entries : {len(log_lines)}")
        print(f"  evidence_chain.log entries: {len(stored_hashes)}")
        print(
            "  (Lines may have been added or removed from one file "
            "without the other being updated to match.)"
        )
        print()

    running_hash = GENESIS_HASH
    tampered_at = None

    check_count = min(len(log_lines), len(stored_hashes))

    for i in range(check_count):

        combined = (
            running_hash + EVIDENCE_CHAIN_SALT + log_lines[i]
        ).encode("utf-8")

        computed_hash = hashlib.sha256(combined).hexdigest()

        if computed_hash != stored_hashes[i]:
            tampered_at = i + 1  # 1-indexed for human readability
            break

        running_hash = computed_hash

    print()
    print("=" * 55)
    print("        EVIDENCE CHAIN VERIFICATION RESULT")
    print("=" * 55)
    print(f"Entries checked: {check_count}")

    if tampered_at is not None:
        print()
        print(f"!! TAMPERING DETECTED at log entry #{tampered_at} !!")
        print()
        print("The affected entry (as it currently reads):")
        print(f"  {log_lines[tampered_at - 1]}")
        print()
        print(
            "This entry's hash does not match what was recorded when "
            "it was first written. Every entry from this point "
            "forward should be treated as unverified."
        )
    else:
        print()
        print("Chain intact — no tampering detected.")
        print(f"All {check_count} entries verified successfully.")

    print("=" * 55)


if __name__ == "__main__":

    print("Evidence Chain Verification Tool")
    print("-" * 40)

    if check_password():
        verify_chain()