import os
import time
import xml.etree.ElementTree as ET

import win32evtlog


# ============================================================
# CONFIGURATION
# ============================================================

SECURITY_LOG = "Security"

# Dynamically default to the current user's Documents folder, or override via env var
DEFAULT_DOCS = os.path.join(os.environ.get("USERPROFILE", os.path.expanduser("~")), "Documents")
MONITORED_ROOT = os.environ.get("DECOY_MONITORED_DIR", DEFAULT_DOCS)

# Windows Security Event ID for object access
EVENT_QUERY = """
<QueryList>
    <Query Id="0">
        <Select Path="Security">
            *[System[(EventID=4663)]]
        </Select>
    </Query>
</QueryList>
"""

NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


# ============================================================
# PARSE WINDOWS SECURITY EVENT
# ============================================================

def parse_event(event_handle):
    """
    Convert a Windows Event Log event into a Python dictionary.
    """

    xml_data = win32evtlog.EvtRender(
        event_handle,
        win32evtlog.EvtRenderEventXml
    )

    root = ET.fromstring(xml_data)

    data = {}

    # Event Record ID
    event_record_id = root.find(
        ".//e:System/e:EventRecordID",
        NAMESPACE
    )

    if event_record_id is not None:
        data["record_id"] = event_record_id.text

    # Timestamp
    time_created = root.find(
        ".//e:System/e:TimeCreated",
        NAMESPACE
    )

    if time_created is not None:
        data["timestamp"] = time_created.attrib.get(
            "SystemTime",
            ""
        )

    # Event Data
    for item in root.findall(
        ".//e:EventData/e:Data",
        NAMESPACE
    ):
        name = item.attrib.get("Name")

        if name:
            data[name] = item.text or ""

    return data


# ============================================================
# CHECK WHETHER FILE BELONGS TO MONITORED FOLDER
# ============================================================

def is_monitored_file(object_name):
    """
    Check whether the accessed object is inside
    the monitored folder.
    """

    if not object_name:
        return False

    normalized_object = object_name.lower()
    normalized_root = MONITORED_ROOT.lower()

    return normalized_object.startswith(normalized_root)


# ============================================================
# PRINT FILE ACCESS EVENT
# ============================================================

def print_file_access(data):
    """
    Display useful information from Event ID 4663.
    """

    object_name = data.get("ObjectName", "")

    if not is_monitored_file(object_name):
        return

    print()
    print("=" * 80)
    print("        WINDOWS FILE ACCESS DETECTED")
    print("=" * 80)

    print(f"Time       : {data.get('timestamp', 'Unknown')}")
    print(f"Event ID   : 4663")
    print(f"File       : {object_name}")
    print(f"Process    : {data.get('ProcessName', 'Unknown')}")
    print(f"Process ID : {data.get('ProcessId', 'Unknown')}")
    print(f"User       : {data.get('SubjectUserName', 'Unknown')}")
    print(f"Access     : {data.get('AccessList', 'Unknown')}")
    print(f"AccessMask : {data.get('AccessMask', 'Unknown')}")
    print(f"Record ID  : {data.get('record_id', 'Unknown')}")

    print("=" * 80)


# ============================================================
# GET LATEST SECURITY EVENTS
# ============================================================

def get_latest_events():
    """
    Retrieve the latest Event ID 4663 events.
    """

    query_handle = win32evtlog.EvtQuery(
        SECURITY_LOG,
        win32evtlog.EvtQueryReverseDirection,
        EVENT_QUERY
    )

    try:
        events = win32evtlog.EvtNext(
            query_handle,
            100,
            1000
        )

        return events

    finally:
        query_handle.Close()


# ============================================================
# MAIN MONITOR
# ============================================================

def monitor_file_access(target_folder=None, event_callback=None):
    global MONITORED_ROOT
    if target_folder:
        MONITORED_ROOT = target_folder

    print("=" * 80)
    print("       AI DECOY SYSTEM - WINDOWS FILE ACCESS MONITOR")
    print("=" * 80)

    print(f"Monitoring folder : {MONITORED_ROOT}")
    print("Event source      : Windows Security")
    print("Event ID          : 4663")
    print()

    print("Initializing...")
    print("Historical events will NOT be displayed.")
    print("Waiting for NEW file-access events...")
    print()

    print("Press CTRL+C to stop.")
    print("=" * 80)

    # --------------------------------------------------------
    # Store already existing event IDs
    # --------------------------------------------------------

    seen_records = set()

    try:

        initial_events = get_latest_events()

        for event in initial_events:

            try:
                data = parse_event(event)

                record_id = data.get("record_id")

                if record_id:
                    seen_records.add(record_id)

            except Exception:
                pass

        print(
            f"Initialized. Ignoring "
            f"{len(seen_records)} existing events."
        )

    except Exception as error:

        print(
            f"[WARNING] Could not initialize "
            f"event history: {error}"
        )

    # --------------------------------------------------------
    # CONTINUOUS MONITORING
    # --------------------------------------------------------

    while True:

        try:

            query_handle = win32evtlog.EvtQuery(
                SECURITY_LOG,
                win32evtlog.EvtQueryReverseDirection,
                EVENT_QUERY
            )

            try:

                events = win32evtlog.EvtNext(
                    query_handle,
                    100,
                    1000
                )

                for event in events:

                    try:

                        data = parse_event(event)

                        record_id = data.get("record_id")

                        # Skip events without record ID
                        if not record_id:
                            continue

                        # Skip events already processed
                        if record_id in seen_records:
                            continue

                        # Remember new event
                        seen_records.add(record_id)

                        # Display the event
                        print_file_access(data)

                        # Notify external callback if configured
                        if event_callback and is_monitored_file(data.get("ObjectName", "")):
                            try:
                                event_callback(data)
                            except Exception as cb_err:
                                print(f"[CALLBACK ERROR] {cb_err}")

                    except Exception as event_error:

                        print(
                            f"[EVENT ERROR] "
                            f"{event_error}"
                        )

            finally:

                query_handle.Close()

            # Check every second
            time.sleep(1)

        # ----------------------------------------------------
        # CTRL+C
        # ----------------------------------------------------

        except KeyboardInterrupt:

            print()
            print("=" * 80)
            print("Stopping Windows File Access Monitor...")
            print("=" * 80)

            break

        # ----------------------------------------------------
        # OTHER ERRORS
        # ----------------------------------------------------

        except Exception as error:

            print()
            print(f"[ERROR] {error}")
            print("Retrying in 2 seconds...")

            time.sleep(2)


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":
    monitor_file_access()