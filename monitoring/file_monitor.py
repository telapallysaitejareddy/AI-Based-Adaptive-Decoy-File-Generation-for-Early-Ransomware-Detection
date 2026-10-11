import os
import time
from datetime import datetime

import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


class SystemFileMonitor(FileSystemEventHandler):

    def print_event(self, event_type, path, destination=None):

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        file_name = os.path.basename(path)

        print("\n" + "=" * 90)
        print(f"TIME        : {timestamp}")
        print(f"EVENT       : {event_type}")
        print(f"FILE NAME   : {file_name}")
        print(f"FILE PATH   : {path}")

        if destination:
            print(f"NEW PATH    : {destination}")

        print("=" * 90)

    def on_created(self, event):

        if not event.is_directory:
            self.print_event(
                "FILE CREATED",
                event.src_path
            )

    def on_modified(self, event):

        if not event.is_directory:
            self.print_event(
                "FILE MODIFIED",
                event.src_path
            )

    def on_deleted(self, event):

        if not event.is_directory:
            self.print_event(
                "FILE DELETED",
                event.src_path
            )

    def on_moved(self, event):

        if not event.is_directory:
            self.print_event(
                "FILE RENAMED / MOVED",
                event.src_path,
                event.dest_path
            )


def get_system_drives():

    drives = []

    for partition in psutil.disk_partitions(
        all=False
    ):

        mount_point = partition.mountpoint

        # Only monitor local Windows drives
        if os.name == "nt":

            if mount_point:
                drives.append(mount_point)

    return drives


def start_system_monitor():

    print("\n" + "=" * 90)
    print("AI-BASED ADAPTIVE DECOY SYSTEM")
    print("SYSTEM-WIDE FILE MONITOR")
    print("=" * 90)

    drives = get_system_drives()

    if not drives:

        print("ERROR: No drives found.")
        return

    print("\nDrives detected:")

    for drive in drives:
        print(f"  -> {drive}")

    print("\nStarting system-wide monitoring...")
    print("Monitoring:")
    print("  CREATE")
    print("  MODIFY")
    print("  DELETE")
    print("  RENAME / MOVE")

    print("\nPress CTRL+C to stop.")
    print("=" * 90)

    event_handler = SystemFileMonitor()

    observer = Observer()

    scheduled_drives = []

    for drive in drives:

        try:

            observer.schedule(
                event_handler,
                drive,
                recursive=True
            )

            scheduled_drives.append(drive)

            print(
                f"[MONITORING] {drive}"
            )

        except Exception as error:

            print(
                f"[WARNING] Could not monitor "
                f"{drive}: {error}"
            )

    if not scheduled_drives:

        print(
            "\nERROR: No drives could be monitored."
        )

        return

    observer.start()

    print("\nSYSTEM MONITOR IS ACTIVE")
    print("=" * 90)

    try:

        while True:

            time.sleep(1)

    except KeyboardInterrupt:

        print(
            "\n\nStopping system-wide monitor..."
        )

        observer.stop()

    observer.join()

    print("System monitor stopped.")


if __name__ == "__main__":

    start_system_monitor()