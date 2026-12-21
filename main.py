from __future__ import annotations

import importlib.util
import logging
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "data" / "file_activity.db"
LOG_PATH = ROOT / "logs" / "application.log"
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
logging.basicConfig(filename=LOG_PATH, level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(threadName)s: %(message)s")

def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load module: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def recent_activity_count(conn: sqlite3.Connection, seconds: int = 30) -> int:
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "file_events" not in tables:
        return 0
    cols = {r[1] for r in conn.execute("PRAGMA table_info(file_events)")}
    if not {"timestamp", "event_type"}.issubset(cols):
        return 0
    cutoff = datetime.fromtimestamp(time.time() - seconds, tz=timezone.utc).isoformat()
    return conn.execute(
        """SELECT COUNT(*) FROM file_events WHERE timestamp >= ?
           AND UPPER(event_type) IN ('CREATED','MODIFIED','DELETED','RENAMED')""",
        (cutoff,)).fetchone()[0]

def generation_worker(stop: threading.Event, generator):
    try:
        seeded = generator.create_decoys(count=None)
        logging.info("Initial adaptive seed created %d decoys", len(seeded))
    except Exception:
        logging.exception("Initial adaptive decoy seeding failed")

    last_generation = 0.0
    while not stop.wait(10):
        try:
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                activity = recent_activity_count(conn, 30)
            # Prototype trigger: rapid changes, not ordinary file openings.
            if activity >= 12 and time.time() - last_generation >= 60:
                amount = max(1, min(20, (activity + 7) // 8))
                created = generator.create_decoys(count=amount)
                last_generation = time.time()
                logging.warning("Activity burst=%d/30s; generated=%d decoys",
                                activity, len(created))
        except Exception:
            logging.exception("Adaptive generation cycle failed")

def main():
    if not DB_PATH.exists():
        raise FileNotFoundError(f"Database not found: {DB_PATH}")
    monitor = load_module("project_file_monitor", ROOT / "monitoring" / "file_monitor.py")
    detector = load_module("project_detector", ROOT / "monitoring" / "detector.py")
    generator = load_module("project_decoy_generator", ROOT / "decoy" / "decoy_generator.py")

    stop = threading.Event()
    handles = []
    file_observer = monitor.start_monitoring()
    handles.append(file_observer)
    detector_handle = detector.start_monitoring()
    handles.append(detector_handle)

    worker = threading.Thread(target=generation_worker, args=(stop, generator),
                              name="AdaptiveDecoyGenerator", daemon=True)
    worker.start()
    logging.info("AI adaptive decoy system started")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logging.info("Shutdown requested")
    finally:
        stop.set()
        for handle in reversed(handles):
            try:
                handle.stop()
            except Exception:
                logging.exception("Component shutdown failed")
        worker.join(timeout=5)
        logging.info("Application stopped")

if __name__ == "__main__":
    main()
