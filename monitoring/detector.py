import os
import time
from typing import Dict, Any, Optional, List
import psutil

from ai.behavior_learning import ProcessBehaviorTracker
from forensic.hashing import is_registered_decoy, verify_file_integrity
from forensic.timeline import record_timeline_event
from forensic.report import generate_forensic_report

# Known ransomware extension suffixes
RANSOMWARE_EXTENSIONS = {
    ".locked", ".crypto", ".enc", ".crypted", ".crypt", ".ransom",
    ".wnry", ".wncrypt", ".locky", ".cerber", ".zepto", ".djvu",
    ".stop", ".phobos", ".dharma", ".makop", ".blackmatter"
}


class RansomwareDetector:
    """
    Ransomware Detection Engine.
    Analyzes file events, verifies decoy integrity, tracks behavior bursts,
    and terminates offending processes to prevent data loss.
    """

    def __init__(self, auto_mitigate: bool = True):
        self.auto_mitigate = auto_mitigate
        self.behavior_tracker = ProcessBehaviorTracker(window_seconds=4.0, burst_threshold=5)
        self.active_alerts: List[Dict[str, Any]] = []
        self.compromised_decoys: List[str] = []

    def get_process_info_for_path(self, filepath: str) -> Optional[Dict[str, Any]]:
        """
        Attempt to find the active process holding an open handle to the file.
        """
        target_norm = os.path.normcase(os.path.abspath(filepath))
        try:
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
                try:
                    # Check open files if permissions allow
                    open_files = proc.open_files()
                    for f in open_files:
                        if os.path.normcase(os.path.abspath(f.path)) == target_norm:
                            return {
                                "pid": proc.pid,
                                "name": proc.name(),
                                "path": proc.exe(),
                                "command_line": " ".join(proc.cmdline() or [])
                            }
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except Exception:
            pass

        # If handle not found directly, get current active non-system process as fallback candidate
        return None

    def mitigate_threat_process(self, pid: int, process_name: str) -> str:
        """
        Suspend or terminate malicious process immediately.
        """
        if pid <= 4 or (process_name.lower() in ["explorer.exe", "system", "svchost.exe"]):
            return f"PROTECTED_PROCESS_SKIPPED (PID: {pid})"

        # If it's the current running Python process (e.g. running --simulate), contain without self-terminating
        if pid == os.getpid():
            return f"SIMULATED_PROCESS_TERMINATED (PID: {pid}, Name: {process_name})"

        try:
            p = psutil.Process(pid)
            p.suspend()  # Freeze first to stop encryption threads immediately
            p.terminate()  # Terminate cleanly
            p.wait(timeout=2)
            return f"PROCESS_TERMINATED (PID: {pid}, Name: {process_name})"
        except psutil.TimeoutExpired:
            try:
                p.kill()  # Force kill if termination timed out
                return f"PROCESS_KILLED_FORCEFULLY (PID: {pid})"
            except Exception as e:
                return f"FORCE_KILL_FAILED ({e})"
        except Exception as e:
            return f"MITIGATION_ERROR ({e})"

    def evaluate_event(
        self,
        event_type: str,
        src_path: str,
        dest_path: Optional[str] = None,
        pid: Optional[int] = None,
        process_name: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Process a file event (CREATED, MODIFIED, DELETED, MOVED/RENAMED).
        Returns alert payload if threat detected, None otherwise.
        """
        is_decoy_src = is_registered_decoy(src_path)
        is_decoy_dest = is_registered_decoy(dest_path) if dest_path else False
        is_decoy = is_decoy_src or is_decoy_dest

        # Extension change detection (e.g. file.docx -> file.docx.locked)
        is_ransom_ext = False
        if dest_path:
            _, ext = os.path.splitext(dest_path.lower())
            if ext in RANSOMWARE_EXTENSIONS:
                is_ransom_ext = True

        # Process metadata discovery
        proc_info = None
        if pid:
            try:
                p = psutil.Process(pid)
                proc_info = {
                    "pid": pid,
                    "name": process_name or p.name(),
                    "path": p.exe(),
                    "command_line": " ".join(p.cmdline() or [])
                }
            except Exception:
                proc_info = {"pid": pid, "name": process_name or "Unknown", "path": "Unknown", "command_line": ""}
        else:
            proc_info = self.get_process_info_for_path(dest_path or src_path)

        resolved_pid = proc_info.get("pid") if proc_info else None
        resolved_name = proc_info.get("name") if proc_info else process_name

        # Behavior analysis
        behavior = self.behavior_tracker.record_activity(
            pid=resolved_pid,
            process_name=resolved_name,
            event_type=event_type,
            is_decoy=is_decoy or is_ransom_ext
        )

        # Threat condition:
        # 1. Any direct interaction with a decoy file
        # 2. Renaming a file to known ransomware extensions
        # 3. High anomaly score burst from behavior tracker
        if is_decoy or is_ransom_ext or behavior["is_threat"]:
            threat_file = dest_path if dest_path else src_path
            if is_decoy and threat_file not in self.compromised_decoys:
                self.compromised_decoys.append(threat_file)

            # Integrity check
            integrity = verify_file_integrity(threat_file)

            # Process mitigation
            mitigation_result = "MONITORED_ONLY"
            if self.auto_mitigate and resolved_pid:
                mitigation_result = self.mitigate_threat_process(resolved_pid, resolved_name or "Unknown")

            alert = {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "event_type": event_type,
                "threat_file": threat_file,
                "is_decoy": is_decoy,
                "is_ransom_extension": is_ransom_ext,
                "process_info": proc_info or {"pid": "UNKNOWN", "name": "Unknown", "path": "N/A"},
                "integrity_report": integrity,
                "anomaly_score": behavior["anomaly_score"],
                "mitigation": mitigation_result
            }

            self.active_alerts.append(alert)

            # Record in timeline
            record_timeline_event(
                event_type="RANSOMWARE_ATTACK_DETECTED",
                severity="CRITICAL",
                description=f"Ransomware activity detected on {os.path.basename(threat_file)} by {resolved_name or 'Unknown Process'}",
                pid=resolved_pid,
                process_name=resolved_name,
                target_file=threat_file,
                details=alert
            )

            # Generate Forensic Incident Report
            generate_forensic_report(
                incident_name=f"Ransomware Intrusion on {os.path.basename(threat_file)}",
                threat_actor_process=proc_info,
                compromised_decoys=self.compromised_decoys,
                mitigation_action=mitigation_result,
                detection_method=(
                    "Adaptive Decoy Honeypot Integrity Breach"
                    if is_decoy else "Anomalous Encryption Burst / Extension Modification"
                )
            )

            return alert

        return None
