import json
import os
import uuid
from datetime import datetime
from typing import Dict, Any, List, Optional
from forensic.hashing import verify_file_integrity, load_registry
from forensic.timeline import get_recent_events

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")


def generate_forensic_report(
    incident_name: str,
    threat_actor_process: Optional[Dict[str, Any]] = None,
    compromised_decoys: Optional[List[str]] = None,
    mitigation_action: str = "PROCESS_TERMINATED",
    detection_method: str = "Adaptive Decoy File Integrity & Entropy Breach"
) -> Dict[str, Any]:
    """
    Generate an in-depth forensic investigation report for a ransomware detection event.
    """
    os.makedirs(REPORTS_DIR, exist_ok=True)
    report_id = f"IR-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Analyze affected decoys
    decoy_analysis = []
    if compromised_decoys:
        for file_path in compromised_decoys:
            analysis = verify_file_integrity(file_path)
            decoy_analysis.append(analysis)

    timeline_excerpt = get_recent_events(limit=15)

    report_data = {
        "report_id": report_id,
        "generated_at": timestamp,
        "incident_name": incident_name,
        "severity": "CRITICAL",
        "detection_method": detection_method,
        "mitigation_status": mitigation_action,
        "threat_process": threat_actor_process or {
            "pid": "UNKNOWN",
            "name": "Unknown executable",
            "path": "Unknown",
            "command_line": "N/A"
        },
        "compromised_decoy_count": len(decoy_analysis),
        "compromised_decoys": decoy_analysis,
        "timeline_evidence": timeline_excerpt,
        "conclusion": (
            f"Early detection succeeded. The anomalous process attempted to alter decoy "
            f"honeypot files. Early mitigation ({mitigation_action}) prevented widespread "
            f"user file encryption."
        )
    }

    # Save JSON report
    json_path = os.path.join(REPORTS_DIR, f"{report_id}.json")
    try:
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=4)
    except Exception as e:
        print(f"[REPORT ERROR] Could not save JSON report: {e}")

    # Save Markdown report
    md_path = os.path.join(REPORTS_DIR, f"{report_id}.md")
    try:
        markdown_content = _format_markdown_report(report_data)
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(markdown_content)
    except Exception as e:
        print(f"[REPORT ERROR] Could not save Markdown report: {e}")

    return report_data


def _format_markdown_report(data: Dict[str, Any]) -> str:
    """Format forensic report data into readable Markdown."""
    proc = data.get("threat_process", {})
    md = f"""# 🛡️ Forensic Incident Investigation Report
**Report ID:** `{data.get('report_id')}`  
**Date/Time:** {data.get('generated_at')}  
**Severity:** **{data.get('severity')}**  
**Mitigation:** `{data.get('mitigation_status')}`  

---

### 1. Executive Summary
An early ransomware intrusion was caught and mitigated by the **AI-Based Adaptive Decoy File Generation System**.  
**Detection Mechanism:** {data.get('detection_method')}  
**Conclusion:** {data.get('conclusion')}

---

### 2. Offending Process Information
- **Process ID (PID):** `{proc.get('pid')}`
- **Process Name:** `{proc.get('name')}`
- **Executable Path:** `{proc.get('path')}`
- **Command Line:** `{proc.get('command_line')}`

---

### 3. Compromised Decoys Analysis
Total Decoys Targeted: **{data.get('compromised_decoy_count')}**

| File Name | Status | Baseline Hash (SHA256) | Baseline Entropy | Current Entropy | Delta |
| :--- | :--- | :--- | :--- | :--- | :--- |
"""
    for d in data.get("compromised_decoys", []):
        fn = os.path.basename(d.get("filepath", "Unknown"))
        status = d.get("status", "unknown")
        b_hash = (d.get("baseline_sha256") or "N/A")[:12] + "..."
        b_ent = d.get("baseline_entropy", 0.0)
        c_ent = d.get("current_entropy", 0.0)
        delta = d.get("entropy_delta", 0.0)
        md += f"| `{fn}` | **{status.upper()}** | `{b_hash}` | {b_ent} | {c_ent} | {delta:+.2f} |\n"

    md += """
---

### 4. Attack Timeline Evidence
| Timestamp | Event | Severity | Description |
| :--- | :--- | :--- | :--- |
"""
    for t in data.get("timeline_evidence", []):
        md += f"| {t.get('timestamp')} | `{t.get('event_type')}` | {t.get('severity')} | {t.get('description')} |\n"

    md += """
---
*Generated automatically by AI-Based Adaptive Decoy File Generation for Early Ransomware Detection System.*
"""
    return md


def list_reports() -> List[Dict[str, Any]]:
    """List all available forensic reports."""
    if not os.path.exists(REPORTS_DIR):
        return []
    reports = []
    for f in os.listdir(REPORTS_DIR):
        if f.endswith(".json"):
            p = os.path.join(REPORTS_DIR, f)
            try:
                with open(p, "r", encoding="utf-8") as fp:
                    reports.append(json.load(fp))
            except Exception:
                pass
    reports.sort(key=lambda r: r.get("generated_at", ""), reverse=True)
    return reports
