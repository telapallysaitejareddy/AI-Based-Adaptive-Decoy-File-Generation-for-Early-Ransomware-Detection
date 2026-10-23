import os
import sys
import time
import json
import streamlit as st
import pandas as pd

# Add project root to sys.path so modules resolve cleanly
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from forensic.hashing import load_registry, verify_file_integrity
from forensic.timeline import load_timeline, clear_timeline
from forensic.report import list_reports
from decoy.decoy_generator import deploy_default_decoys, remove_all_decoys, deploy_decoys_to_directory
from monitoring.detector import RansomwareDetector

# Streamlit Page Config
st.set_page_config(
    page_title="AI Decoy Sentinel | Ransomware Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom Cyber Styling
st.markdown("""
<style>
    .reportview-container {
        background: #0d1117;
    }
    .metric-card {
        background: linear-gradient(135deg, #161b22 0%, #21262d 100%);
        border: 1px solid #30363d;
        border-radius: 10px;
        padding: 18px;
        text-align: center;
        box-shadow: 0 4px 12px rgba(0,0,0,0.3);
    }
    .metric-val {
        font-size: 2.2rem;
        font-weight: 700;
        color: #58a6ff;
        margin: 5px 0;
    }
    .metric-label {
        font-size: 0.85rem;
        color: #8b949e;
        text-transform: uppercase;
        letter-spacing: 1px;
    }
    .alert-banner {
        background: linear-gradient(90deg, rgba(218,54,51,0.2) 0%, rgba(218,54,51,0.05) 100%);
        border-left: 5px solid #f85149;
        padding: 15px 20px;
        border-radius: 6px;
        margin-bottom: 20px;
    }
</style>
""", unsafe_allow_html=True)

# Sidebar
st.sidebar.image("https://img.icons8.com/fluency/96/shield.png", width=64)
st.sidebar.title("AI Decoy Sentinel")
st.sidebar.caption("Adaptive Honeypot & Early Ransomware Defense")
st.sidebar.markdown("---")

test_env_dir = os.path.join(ROOT_DIR, "test_environment")
st.sidebar.subheader("Deployment Target")
target_folder = st.sidebar.text_input("Monitored Folder", value=test_env_dir)

col_s1, col_s2 = st.sidebar.columns(2)
with col_s1:
    if st.button("🚀 Deploy Decoys"):
        with st.spinner("Generating adaptive lures..."):
            new_decoys = deploy_decoys_to_directory(target_folder)
            st.sidebar.success(f"Deployed {len(new_decoys)} decoys!")
            time.sleep(0.5)
            st.rerun()

with col_s2:
    if st.button("🧹 Clear Decoys"):
        count = remove_all_decoys()
        st.sidebar.warning(f"Cleared {count} decoys.")
        time.sleep(0.5)
        st.rerun()

st.sidebar.markdown("---")
st.sidebar.info(
    "💡 **How it works:**\n"
    "1. AI generates realistic lure files (.docx, .xlsx, .pdf, .png).\n"
    "2. Alphabetical traps intercept traversal ransomware.\n"
    "3. Decoy breach immediately triggers process termination and forensic report."
)

# Header
st.title("🛡️ AI-Based Adaptive Decoy System")
st.caption("Early Ransomware Intrusion Detection, Automated Process Mitigation & Forensic Analysis")

# Metrics Data
registry = load_registry()
timeline = load_timeline()
reports = list_reports()

total_decoys = len(registry)
compromised_decoys = [p for p in registry if verify_file_integrity(p).get("tampered")]
threats_detected = len([t for t in timeline if t.get("severity") == "CRITICAL"])

# Top Metrics Row
m1, m2, m3, m4 = st.columns(4)
with m1:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Active Decoys</div>
        <div class="metric-val">{total_decoys}</div>
    </div>
    """, unsafe_allow_html=True)

with m2:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Decoys Compromised</div>
        <div class="metric-val" style="color: {'#f85149' if len(compromised_decoys) > 0 else '#3fb950'};">{len(compromised_decoys)}</div>
    </div>
    """, unsafe_allow_html=True)

with m3:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Threats Intercepted</div>
        <div class="metric-val" style="color: {'#f85149' if threats_detected > 0 else '#58a6ff'};">{threats_detected}</div>
    </div>
    """, unsafe_allow_html=True)

with m4:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Defense Shield</div>
        <div class="metric-val" style="color: #3fb950;">ARMED</div>
    </div>
    """, unsafe_allow_html=True)

st.write("")

# Alert Banner if threats detected
if threats_detected > 0:
    latest_threat = [t for t in timeline if t.get("severity") == "CRITICAL"][-1]
    st.markdown(f"""
    <div class="alert-banner">
        <h4 style="margin: 0; color: #f85149;">🚨 ACTIVE INTRUSION MITIGATED: {latest_threat.get('description')}</h4>
        <p style="margin: 5px 0 0 0; color: #c9d1d9;">Offending Process: <code>{latest_threat.get('process_name', 'Unknown')}</code> (PID: {latest_threat.get('process_id', 'N/A')}) | Action: <strong>TERMINATED</strong></p>
    </div>
    """, unsafe_allow_html=True)

# Main Navigation Tabs
tab_inventory, tab_timeline, tab_reports, tab_simulator = st.tabs([
    "📂 Decoy Inventory",
    "⏱️ Attack Timeline",
    "📑 Forensic Reports",
    "🧪 Ransomware Simulator"
])

# TAB 1: Decoy Inventory
with tab_inventory:
    st.subheader("Deployed Decoy Canary Files")
    if not registry:
        st.info("No decoy files currently deployed. Click 'Deploy Decoys' in the sidebar to populate decoys.")
    else:
        decoy_rows = []
        for path, meta in registry.items():
            integrity = verify_file_integrity(path)
            decoy_rows.append({
                "Filename": str(meta.get("filename", "")),
                "Type": str(meta.get("file_type", "")).upper(),
                "Category": str(meta.get("category", "General")).title(),
                "Status": str(integrity.get("status", "intact")).upper(),
                "Baseline Entropy": float(meta.get("entropy_baseline") or 0.0),
                "Current Entropy": float(integrity.get("current_entropy") or 0.0),
                "Baseline SHA256": str((meta.get("sha256_baseline") or "")[:12] + "..."),
                "Path": str(path)
            })
        df_decoys = pd.DataFrame(decoy_rows)
        st.dataframe(df_decoys, width=1200)

# TAB 2: Attack Timeline
with tab_timeline:
    st.subheader("Real-Time Chronological Attack Timeline")
    col_t1, col_t2 = st.columns([8, 2])
    with col_t2:
        if st.button("Clear Timeline Log"):
            clear_timeline()
            st.rerun()

    if not timeline:
        st.info("No timeline events recorded yet.")
    else:
        t_rows = []
        for ev in reversed(timeline):
            pid_val = ev.get("process_id")
            pid_str = str(pid_val) if pid_val is not None else "N/A"
            t_rows.append({
                "Timestamp": str(ev.get("timestamp", "")),
                "Severity": str(ev.get("severity", "")),
                "Event Type": str(ev.get("event_type", "")),
                "Description": str(ev.get("description", "")),
                "PID": pid_str,
                "Process": str(ev.get("process_name") or "N/A")
            })
        st.dataframe(pd.DataFrame(t_rows), width=1200)

# TAB 3: Forensic Reports
with tab_reports:
    st.subheader("Automated Incident Forensic Reports")
    if not reports:
        st.info("No forensic reports generated yet. Reports are compiled automatically upon decoy tampering.")
    else:
        report_names = [f"{r.get('report_id')} - {r.get('incident_name')}" for r in reports]
        selected_report_name = st.selectbox("Select Report to Inspect", report_names)
        selected_idx = report_names.index(selected_report_name)
        report_data = reports[selected_idx]

        r_col1, r_col2 = st.columns([7, 3])
        with r_col1:
            st.markdown(f"### Report `{report_data.get('report_id')}`")
            st.markdown(f"**Date:** {report_data.get('generated_at')} | **Severity:** `{report_data.get('severity')}`")
            st.markdown(f"**Mitigation Status:** `{report_data.get('mitigation_status')}`")
            st.markdown(f"**Threat Process:** `{report_data.get('threat_process', {}).get('name')}` (PID: {report_data.get('threat_process', {}).get('pid')})")
            st.markdown(f"> {report_data.get('conclusion')}")

            # Affected Decoys Table
            if report_data.get("compromised_decoys"):
                st.write("**Compromised Decoys Evidence:**")
                st.json(report_data.get("compromised_decoys"))

        with r_col2:
            st.write("**Export Report**")
            json_str = json.dumps(report_data, indent=2)
            st.download_button(
                label="📥 Download JSON Report",
                data=json_str,
                file_name=f"{report_data.get('report_id')}.json",
                mime="application/json"
            )

# TAB 4: Ransomware Attack Simulator
with tab_simulator:
    st.subheader("🧪 Safe Ransomware Attack Simulator")
    st.write(
        "Demonstrate the system's ability to intercept ransomware attacks in real time. "
        "This tool safely simulates ransomware actions (encryption / extension renaming / data corruption) "
        "on a decoy canary file to test the detection & forensic pipeline."
    )

    if not registry:
        st.warning("Please deploy decoys first before running the simulation.")
    else:
        decoy_options = list(registry.keys())
        selected_decoy = st.selectbox(
            "Select Decoy to Target in Simulation",
            decoy_options,
            format_func=lambda p: f"{os.path.basename(p)} ({p})"
        )

        sim_type = st.radio(
            "Simulation Attack Vector",
            [
                "Simulate Ransomware Encryption (High Entropy Write)",
                "Simulate Ransomware Append Extension (.locked)",
                "Simulate Ransomware Deletion"
            ]
        )

        if st.button("💥 Launch Safe Attack Simulation"):
            detector = RansomwareDetector(auto_mitigate=True)
            current_pid = os.getpid()
            current_name = "simulated_ransomware.exe"

            if "High Entropy Write" in sim_type:
                # Overwrite file with high-entropy pseudo-random bytes (simulating AES encryption)
                with open(selected_decoy, "wb") as f:
                    f.write(os.urandom(16384))
                alert = detector.evaluate_event(
                    event_type="FILE MODIFIED",
                    src_path=selected_decoy,
                    pid=current_pid,
                    process_name=current_name
                )
                st.success("Simulated encryption payload executed on decoy!")

            elif "Append Extension" in sim_type:
                new_path = selected_decoy + ".locked"
                if os.path.exists(selected_decoy):
                    os.rename(selected_decoy, new_path)
                alert = detector.evaluate_event(
                    event_type="FILE RENAMED / MOVED",
                    src_path=selected_decoy,
                    dest_path=new_path,
                    pid=current_pid,
                    process_name=current_name
                )
                st.success(f"Simulated renaming to {os.path.basename(new_path)} executed!")

            elif "Deletion" in sim_type:
                if os.path.exists(selected_decoy):
                    os.remove(selected_decoy)
                alert = detector.evaluate_event(
                    event_type="FILE DELETED",
                    src_path=selected_decoy,
                    pid=current_pid,
                    process_name=current_name
                )
                st.success("Simulated deletion executed!")

            st.balloons()
            st.info("Threat was intercepted! Check the **Threat Monitor**, **Timeline**, and **Forensic Reports** tabs.")
            time.sleep(1.0)
            st.rerun()
