import json
import os
from datetime import datetime
from typing import Dict, Any, List, Optional

TIMELINE_PATH = os.path.join(os.path.dirname(__file__), "attack_timeline.json")


def load_timeline() -> List[Dict[str, Any]]:
    """Load the event timeline from disk."""
    if os.path.exists(TIMELINE_PATH):
        try:
            with open(TIMELINE_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"[TIMELINE ERROR] Could not read timeline: {e}")
    return []


def save_timeline(timeline: List[Dict[str, Any]]) -> bool:
    """Save the event timeline to disk."""
    try:
        os.makedirs(os.path.dirname(TIMELINE_PATH), exist_ok=True)
        with open(TIMELINE_PATH, "w", encoding="utf-8") as f:
            json.dump(timeline, f, indent=4)
        return True
    except Exception as e:
        print(f"[TIMELINE ERROR] Could not save timeline: {e}")
        return False


def record_timeline_event(
    event_type: str,
    severity: str,
    description: str,
    details: Optional[Dict[str, Any]] = None,
    pid: Optional[int] = None,
    process_name: Optional[str] = None,
    target_file: Optional[str] = None
) -> Dict[str, Any]:
    """
    Record an incident or operational event on the chronological timeline.
    Severity levels: INFO, WARNING, SUSPICIOUS, CRITICAL
    """
    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "iso_timestamp": datetime.now().isoformat(),
        "event_type": event_type,
        "severity": severity.upper(),
        "description": description,
        "process_id": pid,
        "process_name": process_name,
        "target_file": target_file,
        "details": details or {}
    }

    timeline = load_timeline()
    timeline.append(entry)
    save_timeline(timeline)
    return entry


def get_recent_events(limit: int = 50, severity_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve the most recent timeline events."""
    timeline = load_timeline()
    if severity_filter:
        timeline = [e for e in timeline if e.get("severity") == severity_filter.upper()]
    return timeline[-limit:]


def clear_timeline() -> bool:
    """Clear all events in the timeline (for test reset)."""
    return save_timeline([])
