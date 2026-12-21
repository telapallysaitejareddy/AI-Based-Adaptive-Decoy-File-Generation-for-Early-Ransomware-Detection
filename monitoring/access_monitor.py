
import time
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime, timezone

import win32evtlog


# ============================================================
# CONFIGURATION
# ============================================================

SECURITY_LOG = "Security"
EVENT_ID = "4663"

MONITORED_ROOT = r"C:\Users\saite\Documents"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "file_activity.db"

NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}

EVENT_QUERY = """
<QueryList>
    <Query Id="0">
        <Select Path="Security">
            *[System[(EventID=4663)]]
        </Select>
    </Query>
</QueryList>
"""


# ============================================================
# DATABASE
# ============================================================

def initialize_database():
    """Create the database table if it does not already exist."""

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(DB_PATH, timeout=10) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS file_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                file_path TEXT NOT NULL,
                process_name TEXT,
                process_id TEXT,
                username TEXT,
                access TEXT,
                event_id TEXT,
                record_id TEXT
            )
        """)

    print(f"Database: {DB_PATH}")


def save_event(data):
    """Save a monitored file-access event to SQLite."""

    object_name = data.get("ObjectName", "")

    if not is_monitored_file(object_name):
        return False

    timestamp = data.get("timestamp") or datetime.now(
        timezone.utc
    ).isoformat()

    try:
        with sqlite3.connect(DB_PATH, timeout=10) as connection:
            connection.execute("""
                INSERT OR IGNORE INTO file_events (
                    timestamp,
                    event_type,
                    file_path,
                    process_name,
                    process_id,
                    username,
                    access,
                    event_id,
                    record_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                timestamp,
                "ACCESS",
                object_name,
                data.get("ProcessName", ""),
                data.get("ProcessId", ""),
                data.get("SubjectUserName", ""),
                data.get("AccessList", ""),
                EVENT_ID,
                data.get("record_id", "")
            ))

        return True

    except sqlite3.Error as error:
        print(f"[DATABASE ERROR] {error}")
        return False


# ============================================================
# PARSE WINDOWS SECURITY EVENT
# ============================================================

def parse_event(event_handle):
    """Convert a Windows Event Log record into a dictionary."""

    xml_data = win32evtlog.EvtRender(
        event_handle,
        win32evtlog.EvtRenderEventXml
    )

    root = ET.fromstring(xml_data)
    data = {}

    record = root.find(".//e:System/e:EventRecordID", NAMESPACE)
    if record is not None:
        data["record_id"] = record.text or ""

    created = root.find(".//e:System/e:TimeCreated", NAMESPACE)
    if created is not None:
        data["timestamp"] = created.attrib.get("SystemTime", "")

    for item in root.findall(".//e:EventData/e:Data", NAMESPACE):
        name = item.attrib.get("Name")
        if name:
            data[name] = item.text or ""

    return data


# ============================================================
# FILTER MONITORED FILES
# ============================================================

def is_monitored_file(object_name):
    """Return True for objects inside the monitored Documents folder."""

    if not object_name:
        return False

    root = MONITORED_ROOT.rstrip("\\").casefold()
    path = object_name.rstrip("\\").casefold()

    return path == root or path.startswith(root + "\\")


# ============================================================
# DISPLAY EVENTS
# ============================================================

def print_file_access(data):
    """Display a matching file-access event."""

    object_name = data.get("ObjectName", "")

    if not is_monitored_file(object_name):
        return

    print()
    print("=" * 80)
    print("          WINDOWS FILE ACCESS DETECTED")
    print("=" * 80)
    print(f"Time       : {data.get('timestamp', 'Unknown')}")
    print(f"Event ID   : {EVENT_ID}")
    print(f"File       : {object_name}")
    print(f"Process    : {data.get('ProcessName', 'Unknown')}")
    print(f"Process ID : {data.get('ProcessId', 'Unknown')}")
    print(f"User       : {data.get('SubjectUserName', 'Unknown')}")
    print(f"Access     : {data.get('AccessList', 'Unknown')}")
    print(f"AccessMask : {data.get('AccessMask', 'Unknown')}")
    print(f"Record ID  : {data.get('record_id', 'Unknown')}")
    print("=" * 80)


# ============================================================
# READ WINDOWS SECURITY EVENTS
# ============================================================

def get_latest_events():
    """Retrieve the newest Event ID 4663 records."""

    query_handle = win32evtlog.EvtQuery(
        SECURITY_LOG,
        win32evtlog.EvtQueryReverseDirection,
        EVENT_QUERY
    )

    try:
        return win32evtlog.EvtNext(query_handle, 100, 1000)
    finally:
        query_handle.Close()


# ============================================================
# MAIN MONITOR
# ============================================================

def monitor_file_access():
    initialize_database()

    print("=" * 80)
    print("       AI DECOY SYSTEM - WINDOWS FILE ACCESS MONITOR")
    print("=" * 80)
    print(f"Monitoring folder : {MONITORED_ROOT}")
    print(f"Event source      : Windows Security")
    print(f"Event ID          : {EVENT_ID}")
    print("New matching events will be displayed and saved to SQLite.")
    print("Press CTRL+C to stop.")
    print("=" * 80)

    seen_records = set()

    try:
        for event in get_latest_events():
            try:
                data = parse_event(event)
                record_id = data.get("record_id")
                if record_id:
                    seen_records.add(record_id)
            except Exception:
                continue

        print(f"Initialized. Ignoring {len(seen_records)} existing events.")

    except Exception as error:
        print(f"[WARNING] Could not initialize event history: {error}")

    while True:
        try:
            events = get_latest_events()

            for event in events:
                try:
                    data = parse_event(event)
                    record_id = data.get("record_id", "")

                    if not record_id or record_id in seen_records:
                        continue

                    seen_records.add(record_id)

                    if is_monitored_file(data.get("ObjectName", "")):
                        print_file_access(data)

                        if save_event(data):
                            print("[DATABASE] Event saved to SQLite.")

                except Exception as event_error:
                    print(f"[EVENT ERROR] {event_error}")

            time.sleep(1)

        except KeyboardInterrupt:
            print("\nStopping Windows File Access Monitor...")
            break

        except Exception as error:
            print(f"[ERROR] {error}")
            print("Retrying in 2 seconds...")
            time.sleep(2)


if __name__ == "__main__":
    monitor_file_access()
