import time
from collections import defaultdict, deque
from typing import Dict, Any, List, Optional


class ProcessBehaviorTracker:
    """
    Monitors process I/O rates and anomalies to distinguish legitimate user activity
    from rapid automated ransomware encryption loops.
    """

    def __init__(self, window_seconds: float = 5.0, burst_threshold: int = 5):
        self.window_seconds = window_seconds
        self.burst_threshold = burst_threshold
        # PID -> deque of timestamps
        self.process_events: Dict[int, deque] = defaultdict(deque)
        # Process names known to be standard benign Windows components
        self.known_benign = {
            "explorer.exe", "svchost.exe", "searchindexer.exe", "system",
            "taskhostw.exe", "devenv.exe", "code.exe"
        }

    def record_activity(self, pid: Optional[int], process_name: Optional[str], event_type: str, is_decoy: bool) -> Dict[str, Any]:
        """
        Record a file system event and compute anomaly score.
        """
        now = time.time()
        pid_val = pid or 0
        pname = (process_name or "").lower()

        # Prune old events outside window
        q = self.process_events[pid_val]
        while q and now - q[0] > self.window_seconds:
            q.popleft()

        q.append(now)
        burst_count = len(q)
        burst_rate = burst_count / max(self.window_seconds, 1.0)

        # Baseline anomaly score calculation
        anomaly_score = 0.0
        reasons = []

        # Decoy touch is the highest confidence indicator
        if is_decoy:
            anomaly_score = 1.0
            reasons.append(f"Direct interaction with decoy canary file ({event_type})")
        else:
            # Burst rate anomaly
            if burst_count >= self.burst_threshold:
                burst_factor = min(burst_count / self.burst_threshold, 3.0)
                anomaly_score += 0.4 * burst_factor
                reasons.append(f"Rapid file activity burst: {burst_count} operations in {self.window_seconds}s")

            # Unknown process penalty
            if pname and pname not in self.known_benign:
                anomaly_score += 0.2
            elif pname in self.known_benign:
                anomaly_score = max(0.0, anomaly_score - 0.2)

        anomaly_score = min(round(anomaly_score, 2), 1.0)
        is_ransomware_threat = (is_decoy or (burst_count >= self.burst_threshold and anomaly_score >= 0.7))

        return {
            "pid": pid_val,
            "process_name": process_name or "Unknown",
            "burst_count": burst_count,
            "burst_rate_ops_sec": round(burst_rate, 2),
            "anomaly_score": anomaly_score,
            "is_threat": is_ransomware_threat,
            "reasons": reasons
        }

    def reset(self):
        """Reset behavior tracker history."""
        self.process_events.clear()
