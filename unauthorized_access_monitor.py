import win32evtlog
from winotify import Notification, audio
import time

AUTHORIZED_USER = "Admin"
PROTECTED_FOLDER = r"C:\Users\Admin\Desktop\project\file_access_monitoring\protectedfiles"


def show_alert(user, file_path):
    print()
    print("==========================================")
    print("🚨 UNAUTHORIZED ACCESS DETECTED")
    print("User:", user)
    print("File:", file_path)
    print("==========================================")

    toast = Notification(
        app_id="File Access Monitoring System",
        title="UNAUTHORIZED ACCESS DETECTED",
        msg=f"User: {user}\nFile: {file_path}"
    )

    toast.set_audio(audio.Default, loop=False)
    toast.show()


def monitor_security_log():

    server = "localhost"
    log_type = "Security"

    hand = win32evtlog.OpenEventLog(server, log_type)

    print("==========================================")
    print(" UNAUTHORIZED ACCESS MONITOR")
    print("==========================================")
    print("Authorized user:", AUTHORIZED_USER)
    print("Protected folder:", PROTECTED_FOLDER)
    print("Monitoring Windows Security Log...")
    print("Press CTRL+C to stop.")
    print("==========================================")

    flags = (
        win32evtlog.EVENTLOG_FORWARDS_READ
        | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )

    while True:

        events = win32evtlog.ReadEventLog(
            hand,
            flags,
            0
        )

        if events:

            for event in events:

                if event.EventID & 0xFFFF != 4663:
                    continue

                message = str(event.StringInserts)

                if PROTECTED_FOLDER.lower() not in message.lower():
                    continue

                print()
                print("[FILE ACCESS EVENT]")
                print(message)

                user = "Unknown"

                if "Admin" not in message:
                    user = "Other Windows User"

                    show_alert(
                        user,
                        PROTECTED_FOLDER
                    )

        time.sleep(2)


if __name__ == "__main__":
    try:
        monitor_security_log()

    except KeyboardInterrupt:
        print("\nMonitoring stopped.")

    except Exception as error:
        print("Error:", error)