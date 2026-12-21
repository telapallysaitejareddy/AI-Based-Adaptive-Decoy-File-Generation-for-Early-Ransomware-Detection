
import sqlite3
import time
import getpass
import threading
from datetime import datetime, timezone
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "file_activity.db"
MONITOR_ROOT = Path.home()

SKIP_DIRS = {
    "appdata",
    "$recycle.bin",
    "windows",
    "program files",
    "program files (x86)",
    "system volume information",
    ".vscode",
    ".codex",
    "temp",
    "__pycache__",
    "ai-decoy-system"
}

# --------------------------------------------------
# FILTER UNWANTED PATHS
# --------------------------------------------------

def should_ignore(path):
    try:
        path = Path(path).resolve()
        parts = {part.casefold() for part in path.parts}

        # Ignore both project folders, wherever located.
        if "ai-decoy-system" in parts:
            return True

        # Ignore unwanted system/application directories.
        if parts.intersection(SKIP_DIRS):
            return True

        # Ignore SQLite database sidecar files.
        filename = path.name.casefold()

        if filename.endswith((
            ".db-wal",
            ".db-shm",
            ".db-journal",
            ".sqlite-wal",
            ".sqlite-shm",
            ".sqlite-journal"
        )):
            return True

        return False

    except (OSError, ValueError):
        return True


# --------------------------------------------------
# SAVE EVENTS
# --------------------------------------------------

def save_event(event_type, file_path):

    with sqlite3.connect(DB_PATH, timeout=15) as con:

        con.execute("""
            INSERT INTO file_events (
                timestamp, event_type, file_path,
                process_name, process_id, username,
                access, event_id, record_id
            )
            VALUES (?, ?, ?, NULL, NULL, ?, NULL, NULL, NULL)
        """, (
            datetime.now(timezone.utc).isoformat(),
            event_type,
            str(Path(file_path).resolve()),
            getpass.getuser()
        ))

        con.commit()


# --------------------------------------------------
# EVENT HANDLER
# --------------------------------------------------

class FileActivityHandler(FileSystemEventHandler):

    def record(self, event_type, path):

        if should_ignore(path):
            return

        try:
            with sqlite3.connect(DB_PATH, timeout=5) as check:
                row = check.execute(
                    "SELECT 1 FROM decoy_files WHERE LOWER(file_path)=LOWER(?) LIMIT 1",
                    (str(Path(path).resolve(strict=False)),)
                ).fetchone()
            if row:
                return
            save_event(event_type, path)
        except Exception:
            return

    def on_created(self, event):
        if not event.is_directory:
            self.record("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.record("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.record("DELETED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.record("RENAMED", event.src_path)


# --------------------------------------------------
# START MONITORING
# --------------------------------------------------

def start_monitoring():
    """Start the filesystem observer and return it to the application controller."""
    if not DB_PATH.exists():
        raise FileNotFoundError(f"Database not found: {DB_PATH}")
    observer = Observer()
    observer.schedule(FileActivityHandler(), str(MONITOR_ROOT), recursive=True)
    observer.start()
    return observer


if __name__ == "__main__":
    observer = start_monitoring()
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        observer.stop()
        observer.join()
