import math
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

# ============================================================
# CONFIGURATION
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "file_activity.db"
USER_HOME = Path.home().resolve()

SUPPORTED_EXTENSIONS = {
    ".txt", ".csv", ".json", ".md", ".log", ".ini", ".xml",
    ".docx", ".xlsx", ".pptx", ".pdf", ".doc", ".xls", ".ppt",
    ".jpg", ".jpeg", ".png", ".zip", ".py", ".sql",
    ".html", ".htm", ".yaml", ".yml", ".rtf", ".pptm",
    ".xlsm", ".docm", ".mp4", ".mp3"
}

EVENT_WEIGHTS = {
    "ACCESS": 1.0,
    "OPENED": 1.0,
    "READ": 1.0,
    "MODIFIED": 3.0,
    "DELETED": 2.5,
    "RENAMED": 1.5,
    "CREATED": 0.5
}

IGNORED_DIRS = {
    "windows", "program files", "program files (x86)",
    "programdata", "$recycle.bin", "system volume information",
    "appdata", "application data", "local settings",
    "__pycache__", "venv", "env", ".venv", "node_modules",
    ".git", ".svn", ".cache", ".codex", ".agents", ".vscode",
    ".idea", ".npm", ".nuget", ".gradle", ".m2", ".cargo",
    ".rustup", ".local", ".config", ".ssh", "temp", "tmp",
    "cache", "cachedata", "crashdumps", "decoys",
    "system32", "syswow64"
}

IGNORED_FILES = {
    "desktop.ini",
    "thumbs.db",
    "ntuser.dat",
    "ntuser.dat.log",
    "startpagerecent.xml"
}

# Optional additional roots for files outside the user's profile.
# Example: CUSTOM_MONITOR_ROOTS = [r"D:\WorkFiles", r"E:\Personal"]
CUSTOM_MONITOR_ROOTS = []


# ============================================================
# DIRECTORY DISCOVERY
# ============================================================

def discover_monitor_roots():
    """Discover the user's home directory and common folders."""

    roots = {USER_HOME}

    common_folders = [
        "Desktop", "Documents", "Downloads", "Pictures",
        "Videos", "Music", "OneDrive", "WPS Cloud Files"
    ]

    for folder_name in common_folders:
        candidate = USER_HOME / folder_name
        try:
            if candidate.exists() and candidate.is_dir():
                roots.add(candidate.resolve())
        except OSError:
            continue

    for custom_path in CUSTOM_MONITOR_ROOTS:
        try:
            candidate = Path(custom_path).expanduser()
            if candidate.exists() and candidate.is_dir():
                roots.add(candidate.resolve())
        except (OSError, TypeError, ValueError):
            continue

    return sorted(roots, key=lambda path: str(path).casefold())


MONITOR_ROOTS = discover_monitor_roots()


# ============================================================
# PATH UTILITIES AND FILTERING
# ============================================================

def safe_resolve(path):
    """Resolve a path without requiring the file to exist."""

    try:
        return Path(path).expanduser().resolve(strict=False)
    except (OSError, RuntimeError, TypeError, ValueError):
        return None


def is_inside(path, root):
    """Check whether path is root or is located below root."""

    resolved_path = safe_resolve(path)
    resolved_root = safe_resolve(root)

    if resolved_path is None or resolved_root is None:
        return False

    try:
        return (
            resolved_path == resolved_root
            or resolved_root in resolved_path.parents
        )
    except (OSError, ValueError):
        return False


def is_configured_location(path):
    """Check whether a file is under an allowed monitoring root."""

    if is_inside(path, USER_HOME):
        return True

    return any(
        is_inside(path, root)
        for root in CUSTOM_MONITOR_ROOTS
    )


def should_ignore(file_path, event_type=None):
    """
    Exclude system noise, temporary files, application caches
    and this project's own files. Deleted historical paths are
    still evaluated even if the original file no longer exists.
    """

    try:
        raw_path = Path(file_path)
        filename = raw_path.name.casefold()
        suffix = raw_path.suffix.casefold()

        # Microsoft Office lock files, for example ~$report.docx.
        if filename.startswith("~$"):
            return True

        if filename in IGNORED_FILES:
            return True

        if filename.endswith((
            ".tmp", ".temp", ".part", ".crdownload",
            ".download", ".bak", ".db-wal", ".db-shm",
            ".db-journal", ".sqlite-wal", ".sqlite-shm",
            ".sqlite-journal"
        )):
            return True

        if suffix not in SUPPORTED_EXTENSIONS:
            return True

        path = safe_resolve(raw_path)
        if path is None:
            return True

        # Keep the user's home directory and explicitly configured
        # external locations; do not hardcode a Windows username.
        if not is_configured_location(path):
            return True

        if is_inside(path, PROJECT_ROOT):
            return True

        if any(part.casefold() in IGNORED_DIRS for part in path.parts):
            return True

        # Exclude an exported archive named after this project.
        if path.stem.casefold() == PROJECT_ROOT.name.casefold():
            return True

        return False

    except (OSError, RuntimeError, TypeError, ValueError):
        return True


# ============================================================
# DATABASE TABLE
# ============================================================

def create_priority_table(connection):
    """Create the derived priority table if it does not exist."""

    connection.execute("""
        CREATE TABLE IF NOT EXISTS file_priority (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT NOT NULL UNIQUE,
            access_count INTEGER DEFAULT 0,
            modified_count INTEGER DEFAULT 0,
            deleted_count INTEGER DEFAULT 0,
            renamed_count INTEGER DEFAULT 0,
            created_count INTEGER DEFAULT 0,
            total_events INTEGER DEFAULT 0,
            priority_score REAL DEFAULT 0,
            latest_event TEXT,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    connection.commit()


# ============================================================
# RECENCY CALCULATION
# ============================================================

def calculate_recency_bonus(latest_event):
    """Give recent activity a modest bonus with a 30-day half-life."""

    if not latest_event:
        return 0.0

    try:
        event_time = datetime.fromisoformat(
            str(latest_event).replace("Z", "+00:00")
        )

        if event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        age_days = max(
            0.0,
            (now - event_time).total_seconds() / 86400
        )

        return math.pow(0.5, age_days / 30)

    except (ValueError, TypeError, OverflowError):
        return 0.0


# ============================================================
# FILE ACTIVITY ANALYSIS
# ============================================================

def analyze_file_activity():

    if not DB_PATH.exists():
        print("[ERROR] Database not found:", DB_PATH)
        return

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    try:
        create_priority_table(connection)

        # Aggregate historical events. The source file_events table
        # is never deleted or modified by this analyzer.
        rows = connection.execute("""
            SELECT
                file_path,
                UPPER(event_type) AS event_type,
                COUNT(*) AS event_count,
                MAX(timestamp) AS latest_event
            FROM file_events
            WHERE file_path IS NOT NULL
              AND TRIM(file_path) != ''
            GROUP BY file_path, UPPER(event_type)
        """).fetchall()

        file_data = defaultdict(lambda: {
            "ACCESS": 0,
            "MODIFIED": 0,
            "DELETED": 0,
            "RENAMED": 0,
            "CREATED": 0,
            "score": 0.0,
            "total": 0,
            "latest": None
        })

        ignored_count = 0
        unsupported_event_count = 0

        for row in rows:
            file_path = row["file_path"]
            event_type = row["event_type"]
            count = row["event_count"]

            if event_type not in EVENT_WEIGHTS:
                unsupported_event_count += 1
                continue

            if should_ignore(file_path, event_type):
                ignored_count += 1
                continue

            data = file_data[file_path]

            if event_type in ("OPENED", "READ"):
                data["ACCESS"] += count
            else:
                data[event_type] += count

            data["score"] += count * EVENT_WEIGHTS[event_type]
            data["total"] += count

            latest = row["latest_event"]
            if latest and (
                data["latest"] is None
                or str(latest) > str(data["latest"])
            ):
                data["latest"] = latest

        # Rebuild only file_priority; preserve all original history.
        connection.execute("DELETE FROM file_priority")

        results = []

        for file_path, data in file_data.items():
            recency = calculate_recency_bonus(data["latest"])
            final_score = data["score"] * (1 + 0.25 * recency)
            data["score"] = round(final_score, 2)

            connection.execute("""
                INSERT INTO file_priority (
                    file_path,
                    access_count,
                    modified_count,
                    deleted_count,
                    renamed_count,
                    created_count,
                    total_events,
                    priority_score,
                    latest_event,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            """, (
                file_path,
                data["ACCESS"],
                data["MODIFIED"],
                data["DELETED"],
                data["RENAMED"],
                data["CREATED"],
                data["total"],
                data["score"],
                data["latest"]
            ))

            results.append((file_path, data))

        connection.commit()

        results.sort(
            key=lambda item: item[1]["score"],
            reverse=True
        )

        print("\n" + "=" * 75)
        print("AI-BASED ADAPTIVE DECOY SYSTEM")
        print("UNIVERSAL FILE PRIORITY ANALYSIS")
        print("=" * 75)

        print("Database:", DB_PATH)
        print("User folder:", USER_HOME)

        print("\nDISCOVERED MONITOR ROOTS:")
        for root in MONITOR_ROOTS:
            print(" -", root)

        print("\nANALYSIS SUMMARY")
        print("-" * 75)
        print("Files analyzed:", len(results))
        print("Filtered event groups:", ignored_count)
        print("Unsupported event groups:", unsupported_event_count)
        print("Files displayed:", min(20, len(results)))

        print("\nTOP 20 HIGH-PRIORITY FILES")
        print("-" * 75)

        for rank, (file_path, data) in enumerate(results[:20], start=1):
            print(f"\nRANK: {rank}")
            print("FILE:", Path(file_path).name)
            print("PATH:", file_path)
            print("ACCESS:", data["ACCESS"])
            print("MODIFIED:", data["MODIFIED"])
            print("DELETED:", data["DELETED"])
            print("RENAMED:", data["RENAMED"])
            print("CREATED:", data["CREATED"])
            print("TOTAL EVENTS:", data["total"])
            print("PRIORITY SCORE:", data["score"])

        print("\n" + "=" * 75)
        print("[SUCCESS] Universal file analysis completed.")
        print("[DATABASE] Results saved in file_priority.")
        print("[INFO] Original file_events history preserved.")
        print("[INFO] Original user-file contents were not read.")
        print("=" * 75)

    except sqlite3.Error as error:
        connection.rollback()
        print("[DATABASE ERROR]", error)

    except Exception as error:
        connection.rollback()
        print("[ERROR] Analysis failed:", error)

    finally:
        connection.close()


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    analyze_file_activity()
