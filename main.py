import argparse
import os
import sys
import subprocess
import time

# Ensure UTF-8 output encoding on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Ensure project root is in path
ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from decoy.decoy_generator import deploy_decoys_to_directory, remove_all_decoys
from monitoring.file_monitor import start_system_monitor
from monitoring.detector import RansomwareDetector
from forensic.hashing import load_registry, verify_file_integrity
from forensic.timeline import load_timeline
from forensic.report import list_reports


def print_banner():
    banner = """
================================================================================
          AI-BASED ADAPTIVE DECOY FILE GENERATION SYSTEM
                  FOR EARLY RANSOMWARE DETECTION
================================================================================
"""
    print(banner)


def show_status():
    print_banner()
    registry = load_registry()
    timeline = load_timeline()
    reports = list_reports()

    print(f"[*] Total Active Decoys : {len(registry)}")
    tampered_count = 0
    for path, meta in registry.items():
        res = verify_file_integrity(path)
        status = res.get("status", "intact")
        if status != "intact":
            tampered_count += 1
        fn = meta.get("filename")
        ent = res.get("current_entropy", 0.0)
        print(f"    - {fn:<35} [{status.upper()}] (Entropy: {ent})")

    print(f"\n[*] Compromised Decoys  : {tampered_count}")
    print(f"[*] Timeline Events     : {len(timeline)}")
    print(f"[*] Forensic Reports    : {len(reports)}")
    if reports:
        print(f"    - Latest Report ID  : {reports[0].get('report_id')} ({reports[0].get('incident_name')})")
    print("=" * 80)


def run_simulation(target_dir: str):
    print_banner()
    print("[*] Initiating Safe Ransomware Attack Simulation...")
    # Step 1: Ensure decoys exist
    registry = load_registry()
    if not registry:
        print("[+] No active decoys found. Deploying new adaptive decoys first...")
        deploy_decoys_to_directory(target_dir, count=4)
        registry = load_registry()

    target_file = list(registry.keys())[0]
    filename = os.path.basename(target_file)
    print(f"[+] Targeted Canary Decoy : {filename} ({target_file})")

    # Step 2: Simulate malicious high-entropy write (AES encryption simulation)
    print(f"[!] Simulating Ransomware Process Encrypting '{filename}'...")
    with open(target_file, "wb") as f:
        f.write(os.urandom(8192))

    # Step 3: Trigger detector evaluation
    detector = RansomwareDetector(auto_mitigate=True)
    alert = detector.evaluate_event(
        event_type="FILE MODIFIED",
        src_path=target_file,
        pid=os.getpid(),
        process_name="simulated_ransomware.exe"
    )

    if alert:
        print("\n" + "=" * 80)
        print("[CRITICAL ALERT] EARLY DETECTION SUCCESSFUL - RANSOMWARE INTERCEPTED!")
        print(f"[*] Threat Target : {alert['threat_file']}")
        print(f"[*] Detected PID  : {alert['process_info'].get('pid')} ({alert['process_info'].get('name')})")
        print(f"[*] Anomaly Score : {alert['anomaly_score']}")
        print(f"[*] Mitigation    : {alert['mitigation']}")
        print("=" * 80)
        print("[+] Forensic incident report and attack timeline have been generated.\n")
    else:
        print("[-] Simulation finished.")


def main():
    parser = argparse.ArgumentParser(
        description="AI-Based Adaptive Decoy File Generation for Early Ransomware Detection"
    )
    parser.add_argument(
        "--deploy",
        nargs="?",
        const="",
        help="Deploy adaptive decoys to specified folder or default test_environment"
    )
    parser.add_argument(
        "--monitor",
        action="store_true",
        help="Start the real-time file sentinel and ransomware detector"
    )
    parser.add_argument(
        "--dashboard",
        action="store_true",
        help="Launch the interactive Streamlit defense dashboard"
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Display decoy inventory, integrity status, and forensic alerts"
    )
    parser.add_argument(
        "--simulate",
        action="store_true",
        help="Run a safe ransomware attack simulation to demonstrate early detection"
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Safely remove all deployed decoy files"
    )

    args = parser.parse_args()

    default_target = os.path.join(ROOT_DIR, "test_environment")

    if args.status:
        show_status()
    elif args.clean:
        print_banner()
        count = remove_all_decoys()
        print(f"[+] Successfully removed {count} decoy files.")
    elif args.deploy is not None:
        target = args.deploy if args.deploy else default_target
        print_banner()
        print(f"[*] Deploying adaptive decoy files to: {target}")
        deployed = deploy_decoys_to_directory(target)
        print(f"[+] Successfully deployed {len(deployed)} adaptive decoys.")
        for d in deployed:
            print(f"    - {d['filename']} ({d['file_type'].upper()}) [SHA256: {d['sha256_baseline'][:10]}...]")
    elif args.simulate:
        run_simulation(default_target)
    elif args.dashboard:
        print_banner()
        print("[*] Launching Streamlit Defense Dashboard...")
        app_path = os.path.join(ROOT_DIR, "dashboard", "app.py")
        venv_python = os.path.join(ROOT_DIR, ".venv", "Scripts", "streamlit.exe")
        cmd = [venv_python if os.path.exists(venv_python) else "streamlit", "run", app_path]
        subprocess.run(cmd)
    elif args.monitor:
        print_banner()
        # If no decoys exist, deploy baseline decoys first
        if not load_registry():
            print("[+] Deploying initial decoys to test environment...")
            deploy_decoys_to_directory(default_target)
        start_system_monitor(target_directories=[default_target])
    else:
        # Default behavior: show status and helpful menu
        show_status()
        print("\nAvailable Commands:")
        print("  python main.py --deploy       : Deploy adaptive decoys to test_environment")
        print("  python main.py --monitor      : Start real-time sentinel monitor and detector")
        print("  python main.py --dashboard    : Launch Streamlit defense dashboard")
        print("  python main.py --simulate     : Run safe ransomware attack simulation test")
        print("  python main.py --clean        : Clean up and delete all decoys")
        print("  python main.py --status       : View current decoy inventory and threat state\n")


if __name__ == "__main__":
    main()
