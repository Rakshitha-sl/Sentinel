"""
Windows Service wrapper for file_monitor.py

Requires: pip install pywin32

Install / control the service (run Command Prompt AS ADMINISTRATOR):
    python monitor_service.py install
    python monitor_service.py start
    python monitor_service.py stop
    python monitor_service.py remove

IMPORTANT LIMITATION:
Windows Services run in "Session 0" with no interactive desktop, so
winotify toast popups will NOT appear when running this way. You will
still get: activity_log.txt entries, email alerts, and quarantine
actions — just no on-screen popup.

If you want popups AND auto-start, use Task Scheduler instead:
    - Create a Basic Task
    - Trigger: "At log on" (your user)
    - Action: Start a program -> python.exe -> file_monitor.py
    - Check "Run with highest privileges" if needed
This runs file_monitor.py as your normal interactive user session,
so popups work, and it still starts automatically at login.
"""

import win32serviceutil
import win32service
import win32event
import servicemanager
import sys
import os
import subprocess


class FileMonitorService(win32serviceutil.ServiceFramework):

    _svc_name_ = "FileAccessMonitorService"
    _svc_display_name_ = "File Access Monitoring System"
    _svc_description_ = (
        "Monitors a protected folder for suspicious file activity "
        "(extension tampering, malware test signatures) and sends "
        "email/log alerts."
    )

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self.process = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.hWaitStop)

        if self.process:
            try:
                self.process.terminate()
            except Exception:
                pass

    def SvcDoRun(self):
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, '')
        )

        script_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "file_monitor.py"
        )

        # Launch file_monitor.py as a subprocess using the same
        # Python interpreter the service is running under.
        self.process = subprocess.Popen(
            [sys.executable, script_path]
        )

        win32event.WaitForSingleObject(
            self.hWaitStop,
            win32event.INFINITE
        )


if __name__ == '__main__':
    win32serviceutil.HandleCommandLine(FileMonitorService)