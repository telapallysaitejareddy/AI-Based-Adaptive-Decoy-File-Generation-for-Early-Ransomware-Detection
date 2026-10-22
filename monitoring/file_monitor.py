import os
import time
from datetime import datetime
from typing import Optional, List, Callable

import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from monitoring.detector import RansomwareDetector


class SystemFileMonitor(FileSystemEventHandler):

    def __init__(self, detector: Optional[RansomwareDetector] = None, event_callback: Optional[Callable] = None):
        super().__init__()
        self.detector = detector or RansomwareDetector()
        self.event_callback = event_callback

    def is_ignored(self, path: str) -> bool:
        """Filter out git, venv, and editor temp file churn."""
        norm = path.replace("\\", "/").lower()
        ignore_substrings = ["/.git/", "/.venv/", "/venv/", "/__pycache__/", "/.system_generated/", ".tmp", "~$"]
        return any(sub in norm for sub in ignore_substrings)

    def print_event(self, event_type: str, path: str, destination: Optional[str] = None):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        file_name = os.path.basename(path)

        print("\n" + "=" * 90)
        print(f"TIME        : {timestamp}")
        print(f"EVENT       : {event_type}")
        print(f"FILE NAME   : {file_name}")
        print(f"FILE PATH   : {path}")
        if destination:
            print(f"NEW PATH    : {destination}")
        print("=" * 90)

    def handle_event(self, event_type: str, src_path: str, dest_path: Optional[str] = None):
        if self.is_ignored(src_path) or (dest_path and self.is_ignored(dest_path)):
            return

        self.print_event(event_type, src_path, dest_path)

        # Notify external observer if any
        if self.event_callback:
            try:
                self.event_callback(event_type, src_path, dest_path)
            except Exception:
                pass

        # Evaluate against Ransomware Detection Engine
        alert = self.detector.evaluate_event(
            event_type=event_type,
            src_path=src_path,
            dest_path=dest_path
        )

        if alert:
            print("\n" + "!" * 90)
            print("🚨 [CRITICAL ALERT] RANSOMWARE THREAT DETECTED BY AI DECOY SYSTEM!")
            print(f"Target Decoy: {alert['threat_file']}")
            print(f"Offender PID: {alert['process_info'].get('pid')} ({alert['process_info'].get('name')})")
            print(f"Mitigation  : {alert['mitigation']}")
            print("Forensic Incident Report & Attack Timeline have been generated.")
            print("!" * 90 + "\n")

    def on_created(self, event):
        if not event.is_directory:
            self.handle_event("FILE CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.handle_event("FILE MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.handle_event("FILE DELETED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.handle_event("FILE RENAMED / MOVED", event.src_path, event.dest_path)


def get_system_drives() -> List[str]:
    drives = []
    for partition in psutil.disk_partitions(all=False):
        mount_point = partition.mountpoint
        if os.name == "nt":
            if mount_point and os.path.exists(mount_point):
                drives.append(mount_point)
    return drives


def start_system_monitor(
    target_directories: Optional[List[str]] = None,
    detector: Optional[RansomwareDetector] = None,
    event_callback: Optional[Callable] = None
):
    print("\n" + "=" * 90)
    print("AI-BASED ADAPTIVE DECOY SYSTEM")
    print("SYSTEM FILE & RANSOMWARE SENTINEL MONITOR")
    print("=" * 90)

    dirs_to_watch = target_directories or get_system_drives()
    if not dirs_to_watch:
        print("ERROR: No directories or drives available to monitor.")
        return

    print("\nMonitoring targets:")
    for d in dirs_to_watch:
        print(f"  -> {d}")

    print("\nMonitoring:")
    print("  CREATE | MODIFY | DELETE | RENAME / MOVE | DECOY CANARY BREACHES")
    print("\nPress CTRL+C to stop.")
    print("=" * 90)

    event_handler = SystemFileMonitor(detector=detector, event_callback=event_callback)
    observer = Observer()
    scheduled_targets = []

    for target in dirs_to_watch:
        try:
            observer.schedule(event_handler, target, recursive=True)
            scheduled_targets.append(target)
            print(f"[ACTIVE] Watching {target}")
        except Exception as error:
            print(f"[WARNING] Could not monitor {target}: {error}")

    if not scheduled_targets:
        print("\nERROR: No directories could be monitored.")
        return

    observer.start()
    print("\nSYSTEM SENTINEL MONITOR IS ACTIVE")
    print("=" * 90)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\nStopping sentinel monitor...")
        observer.stop()
    observer.join()
    print("Sentinel monitor stopped.")


if __name__ == "__main__":
    start_system_monitor()