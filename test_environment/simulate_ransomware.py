import os
import sys
import time
import argparse
import random
from typing import Optional, List, Dict, Any

# Add project root to path
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

# Ensure UTF-8 output encoding on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from decoy.decoy_generator import deploy_decoys_to_directory
from monitoring.detector import RansomwareDetector
from forensic.hashing import load_registry, calculate_entropy, verify_file_integrity
from forensic.timeline import load_timeline


def print_banner():
    print("""
================================================================================
              ADVANCED RANSOMWARE ATTACK SIMULATION FRAMEWORK
                  AI Decoy Early Detection Validation Suite
================================================================================
""")


def setup_sample_user_files(target_dir: str):
    """Create benign realistic user documents in the target folder."""
    user_files = [
        ("quarterly_sales_report.docx", "Quarterly sales figures and client account details.\n" * 10),
        ("project_roadmap_2026.docx", "Project deliverables, sprint schedules, and milestone targets.\n" * 10),
        ("presentation_draft.txt", "Slide outlines for quarterly board review meeting.\n" * 15),
        ("client_meeting_notes.txt", "Discussion notes from quarterly partner sync.\n" * 10)
    ]
    created = []
    for fname, content in user_files:
        p = os.path.join(target_dir, fname)
        if not os.path.exists(p):
            with open(p, "w", encoding="utf-8") as f:
                f.write(content)
            created.append(p)
    return created


def run_attack_scenario(attack_type: str = "encryption", target_dir: Optional[str] = None):
    print_banner()
    if target_dir is None:
        target_dir = os.path.join(ROOT_DIR, "test_environment")

    os.makedirs(target_dir, exist_ok=True)
    print(f"[*] Target Directory: {target_dir}")
    print(f"[*] Attack Scenario : {attack_type.upper()}")

    # 1. Setup user files
    print("\n[Step 1] Verifying user documents in protected environment...")
    user_docs = setup_sample_user_files(target_dir)
    print(f"[+] Found/Created {len(user_docs)} genuine user files.")

    # 2. Deploy adaptive decoys
    print("\n[Step 2] Deploying AI Adaptive Decoy Files (with Alphabetical Edge Traps)...")
    deployed = deploy_decoys_to_directory(target_dir, count=5)
    print(f"[+] Deployed {len(deployed)} adaptive decoys.")
    for d in deployed:
        print(f"    - {d['filename']} [{d['file_type'].upper()}]")

    # 3. Simulate Ransomware Traversal
    print(f"\n[Step 3] Launching simulated ransomware attack process (PID: {os.getpid()})...")
    time.sleep(1.0)

    # Ransomware scans directory in sorted alphabetical order
    all_files = sorted(os.listdir(target_dir))
    print(f"[*] Ransomware discovered {len(all_files)} total files to encrypt.")
    print("[*] Traversing files in alphabetical sequence...")

    detector = RansomwareDetector(auto_mitigate=True)
    start_time = time.perf_counter()

    intercepted = False
    files_processed = 0
    victim_user_files = 0
    sacrificed_decoys = 0

    for fname in all_files:
        filepath = os.path.join(target_dir, fname)
        if not os.path.isfile(filepath):
            continue

        files_processed += 1
        print(f"    -> Accessing: {fname} ...", end=" ")

        # Perform the malicious action
        if attack_type == "encryption":
            # Simulate AES-256 encryption: overwrite file with high-entropy bytes
            entropy_before = calculate_entropy(filepath)
            with open(filepath, "wb") as f:
                f.write(os.urandom(8192))
            entropy_after = calculate_entropy(filepath)

            # Trigger detection evaluation
            alert = detector.evaluate_event(
                event_type="FILE MODIFIED",
                src_path=filepath,
                pid=os.getpid(),
                process_name="ransomware_test.exe"
            )

        elif attack_type == "extension_rename":
            new_path = filepath + ".locked"
            os.rename(filepath, new_path)
            alert = detector.evaluate_event(
                event_type="FILE RENAMED / MOVED",
                src_path=filepath,
                dest_path=new_path,
                pid=os.getpid(),
                process_name="ransomware_test.exe"
            )

        elif attack_type == "wipe":
            os.remove(filepath)
            alert = detector.evaluate_event(
                event_type="FILE DELETED",
                src_path=filepath,
                pid=os.getpid(),
                process_name="ransomware_test.exe"
            )
        else:
            alert = None

        if alert:
            latency_ms = (time.perf_counter() - start_time) * 1000
            print("ALERT TRIGGERED!")
            intercepted = True
            sacrificed_decoys += 1
            print("\n" + "=" * 80)
            print("[CRITICAL INTERCEPTION] RANSOMWARE CAUGHT BY AI DECOY CANARY!")
            print(f"[*] Detection Latency    : {latency_ms:.2f} ms")
            print(f"[*] Trigger Decoy File   : {fname}")
            print(f"[*] Offending Process ID : {alert['process_info'].get('pid')}")
            print(f"[*] Threat Mitigation    : {alert['mitigation']}")
            print(f"[*] Incident Forensic ID : Recorded in forensic/reports/")
            print("=" * 80)
            break
        else:
            print("Done.")
            victim_user_files += 1

    # 4. Summary & Early Detection Efficacy
    print("\n" + "=" * 80)
    print("                    ATTACK SIMULATION SUMMARY")
    print("=" * 80)
    print(f"[*] Total Files Checked Before Halt : {files_processed} of {len(all_files)}")
    print(f"[*] Canary Decoys Sacrificed        : {sacrificed_decoys}")
    print(f"[*] User Genuine Files Destroyed    : {victim_user_files}")
    saved_user_files = max(0, len(user_docs) - victim_user_files)
    protection_rate = (saved_user_files / len(user_docs) * 100) if user_docs else 100.0
    print(f"[*] User File Protection Rate       : {protection_rate:.1f}%")
    print(f"[*] Interception Successful         : {'YES (EARLY CONTAINMENT)' if intercepted else 'NO'}")
    print("=" * 80 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulate real-world ransomware attack scenarios")
    parser.add_argument(
        "--scenario",
        choices=["encryption", "extension_rename", "wipe"],
        default="encryption",
        help="Type of attack scenario to execute"
    )
    args = parser.parse_args()
    run_attack_scenario(attack_type=args.scenario)
