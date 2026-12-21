
"""
Distributed decoy-file monitoring and early attack detection.

Watches parent directories of registered ACTIVE decoys.
Only exact registered decoy paths can trigger security alerts.
Newly registered decoys are discovered automatically.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "file_activity.db"
REFRESH_SECONDS = 5

logger = logging.getLogger("AI_Decoy.Detector")


# --------------------------------------------------
# DATABASE SETUP
# --------------------------------------------------

def initialize_database() -> None:
    if not DB_PATH.exists():
        raise FileNotFoundError(f"Database not found: {DB_PATH}")

    with sqlite3.connect(DB_PATH, timeout=15) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                decoy_id INTEGER,
                file_path TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                detected_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'NEW'
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_alerts_time
            ON security_alerts(detected_at)
        """)

        connection.commit()


# --------------------------------------------------
# PATH / REGISTRY HELPERS
# --------------------------------------------------

def normalize_path(file_path: str | Path) -> str:
    """Normalize a path for Windows case-insensitive matching."""
    return str(Path(file_path).resolve(strict=False)).casefold()


def get_active_decoy_directories() -> set[Path]:
    """Get existing parent directories of ACTIVE registered decoys."""

    with sqlite3.connect(DB_PATH, timeout=15) as connection:
        rows = connection.execute("""
            SELECT file_path
            FROM decoy_files
            WHERE status = 'ACTIVE'
        """).fetchall()

    directories: set[Path] = set()

    for (file_path,) in rows:
        if not file_path:
            continue

        try:
            parent = Path(file_path).resolve(strict=False).parent

            if parent.is_dir():
                directories.add(parent)

        except (OSError, RuntimeError, ValueError):
            logger.exception("Could not resolve decoy directory: %s", file_path)

    return directories


# --------------------------------------------------
# ALERT GENERATION
# --------------------------------------------------

def generate_alert(file_path: str, event_type: str) -> None:
    """Create an alert only for an exact ACTIVE registered decoy."""

    normalized_path = normalize_path(file_path)
    timestamp = datetime.now(timezone.utc).isoformat()

    descriptions = {
        "MODIFIED": "Registered decoy file was modified.",
        "DELETED": "Registered decoy file was deleted.",
        "RENAMED": "Registered decoy file was renamed or moved.",
    }

    description = descriptions.get(
        event_type,
        "Unexpected activity detected on a registered decoy."
    )

    with sqlite3.connect(DB_PATH, timeout=15) as connection:
        connection.execute("BEGIN IMMEDIATE")

        row = connection.execute("""
            SELECT id, file_path
            FROM decoy_files
            WHERE LOWER(file_path) = LOWER(?)
              AND status = 'ACTIVE'
            LIMIT 1
        """, (normalized_path,)).fetchone()

        if row is None:
            connection.rollback()
            return

        decoy_id, registered_path = row

        update = connection.execute("""
            UPDATE decoy_files
            SET status = 'TRIGGERED'
            WHERE id = ? AND status = 'ACTIVE'
        """, (decoy_id,))

        if update.rowcount != 1:
            connection.rollback()
            return

        connection.execute("""
            INSERT INTO security_alerts (
                decoy_id,
                file_path,
                event_type,
                severity,
                description,
                detected_at,
                status
            )
            VALUES (?, ?, ?, 'HIGH', ?, ?, 'NEW')
        """, (
            decoy_id,
            registered_path,
            event_type,
            description,
            timestamp,
        ))

        connection.commit()

    logger.warning(
        "SECURITY ALERT | Event=%s | Severity=HIGH | Decoy=%s | Time=%s",
        event_type,
        registered_path,
        timestamp,
    )


# --------------------------------------------------
# FILESYSTEM EVENT HANDLER
# --------------------------------------------------

class DecoyEventHandler(FileSystemEventHandler):
    """Match filesystem events against registered decoy paths."""

    def on_modified(self, event) -> None:
        if not event.is_directory:
            generate_alert(event.src_path, "MODIFIED")

    def on_deleted(self, event) -> None:
        if not event.is_directory:
            generate_alert(event.src_path, "DELETED")

    def on_moved(self, event) -> None:
        if not event.is_directory:
            generate_alert(event.src_path, "RENAMED")


# --------------------------------------------------
# DETECTOR HANDLE
# --------------------------------------------------

class DetectorHandle:
    """Provides a clean shutdown interface for main.py."""

    def __init__(
        self,
        observer: Observer,
        refresh_thread: threading.Thread,
        stop_event: threading.Event,
    ):
        self.observer = observer
        self.refresh_thread = refresh_thread
        self.stop_event = stop_event

    def stop(self) -> None:
        """Stop directory refresh and filesystem monitoring."""

        self.stop_event.set()

        if self.refresh_thread.is_alive():
            self.refresh_thread.join(timeout=10)

        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join(timeout=10)

        logger.info("Decoy detection monitoring stopped")


# --------------------------------------------------
# START / REFRESH MONITORING
# --------------------------------------------------

def start_monitoring() -> DetectorHandle:
    initialize_database()

    handler = DecoyEventHandler()
    observer = Observer()
    stop_event = threading.Event()

    scheduled_directories: set[str] = set()
    scheduled_lock = threading.Lock()

    def schedule_registered_directories() -> None:
        """Discover and watch newly registered decoy directories."""

        for directory in get_active_decoy_directories():
            key = normalize_path(directory)

            with scheduled_lock:
                if key in scheduled_directories:
                    continue

                try:
                    observer.schedule(
                        handler,
                        str(directory),
                        recursive=False,
                    )

                    scheduled_directories.add(key)

                    logger.info("Now monitoring decoy directory: %s", directory)

                except (OSError, RuntimeError):
                    logger.exception(
                        "Could not monitor decoy directory: %s",
                        directory,
                    )

    def refresh_worker() -> None:
        """Periodically discover newly generated decoys."""

        while not stop_event.wait(REFRESH_SECONDS):
            try:
                schedule_registered_directories()
            except Exception:
                logger.exception("Detector directory refresh failed")

    # Schedule existing directories before starting the observer.
    schedule_registered_directories()

    observer.start()

    refresh_thread = threading.Thread(
        target=refresh_worker,
        name="DecoyDirectoryRefresh",
        daemon=True,
    )

    refresh_thread.start()

    logger.info(
        "Decoy detector started | Database=%s | Initial directories=%d",
        DB_PATH,
        len(scheduled_directories),
    )

    return DetectorHandle(
        observer=observer,
        refresh_thread=refresh_thread,
        stop_event=stop_event,
    )


# --------------------------------------------------
# STANDALONE EXECUTION
# --------------------------------------------------

if __name__ == "__main__":

    logging.basicConfig(
        filename=PROJECT_ROOT / "logs" / "application.log",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(threadName)s: %(message)s",
    )

    handle = None

    try:
        handle = start_monitoring()

        stop = threading.Event()

        while not stop.wait(1):
            pass

    except KeyboardInterrupt:
        logger.info("Standalone detector shutdown requested")

    except Exception:
        logger.exception("Standalone detector failed")
        raise

    finally:
        if handle is not None:
            handle.stop()
