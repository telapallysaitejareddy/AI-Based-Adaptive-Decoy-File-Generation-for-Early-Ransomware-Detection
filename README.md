# 🛡️ AI-Based Adaptive Decoy File Generation for Early Ransomware Detection

[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Architecture](https://img.shields.io/badge/Architecture-Honeypot%20%2B%20ML-orange.svg)](#system-architecture)
[![Dashboard](https://img.shields.io/badge/UI-Streamlit-red.svg)](https://streamlit.io/)

An intelligent, active-defense cybersecurity system designed to detect and mitigate zero-day ransomware attacks within milliseconds. By adaptively deploying high-interaction lure decoy files (honeypots) with strategic traversal traps, monitoring cryptographic Shannon entropy shifts, and terminating malicious processes at the point of early canary breach, the system protects genuine user files with **100% data preservation**.

---

## 📑 Table of Contents
- [Executive Overview](#-executive-overview)
- [System Architecture](#-system-architecture)
- [Key Features & Innovations](#-key-features--innovations)
- [Project Structure](#-project-structure)
- [Prerequisites & Installation](#-prerequisites--installation)
- [Quick Start Guide](#-quick-start-guide)
- [Ransomware Simulation & Efficacy](#-ransomware-simulation--efficacy)
- [Forensic Incident Response](#-forensic-incident-response)
- [Web Defense Dashboard (SOC)](#-web-defense-dashboard-soc)
- [Unit Testing & Verification](#-unit-testing--verification)

---

## 🎯 Executive Overview

Traditional signature-based antivirus solutions struggle against modern, rapidly mutating zero-day ransomware families. Behavioral heuristic detection often triggers only after dozens or hundreds of critical user files have already been permanently encrypted.

This project implements an **AI-driven canary honeypot defense**:
1. **Adaptive Lure Generation:** Leverages context-aware naming heuristics and alphabetical edge traps (`!00_`, `~zzz_`) to ensure traversing ransomware attacks decoys **first**.
2. **Multi-Format Canary Engine:** Generates genuine, syntactically authentic `.docx`, `.xlsx`, `.pdf`, `.png`, and `.txt` files containing realistic business, credential, and financial lure data.
3. **K-Means Directory Risk Clustering:** Analyzes directory depth, file count, document ratios, and recency to intelligently allocate optimal decoy density to high-risk folders.
4. **Real-Time Cryptographic & Shannon Entropy Analysis:** Evaluates file modifications in real time. Sudden entropy jumps (> 7.4 bits/byte) immediately signify encryption attempts.
5. **Zero-Day Process Containment:** Automatically freezes (`suspend()`) and terminates (`terminate()`) the culprit process before genuine user files are reached.
6. **Forensic Timeline & Incident Reporting:** Automatically compiles detailed incident analysis reports (JSON and Markdown) capturing offending PID, command line, affected decoys, and hash diffs.

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    subgraph "1. AI Assessment & Decoy Deployment"
        A[File System & Target Directories] --> B[K-Means Directory Risk Clusterer]
        B --> C[AI Lure Name Generator]
        C --> D[Adaptive Decoy Engine]
        D -->|Generates .docx, .xlsx, .pdf, .png, .txt| E[Decoy Files Deployed]
        E --> F[Forensic Baseline Registry: SHA-256 + Shannon Entropy]
    end

    subgraph "2. Real-Time Sentinel & Interception"
        G[Ransomware Attack Initiated] -->|Traverses Directory| H{Touches Decoy Canary?}
        H -->|Yes| I[Watchdog Sentinel / Windows Event 4663]
        I --> J[Integrity & Entropy Verification Engine]
        J -->|Entropy Spike > 7.4 or Hash Mismatch| K[Ransomware Detector Alert]
        K --> L[Process Isolation & Termination psutil]
    end

    subgraph "3. Forensics & SOC Visualization"
        K --> M[Chronological Attack Timeline]
        K --> N[Automated Forensic Incident Report IR-XXXXXX]
        M --> O[Streamlit Cyber SOC Dashboard]
        N --> O
        F --> O
    end
```

---

## ✨ Key Features & Innovations

### 1. Alphabetical Traversal Trapping
Ransomware crawlers (such as *WannaCry*, *Locky*, *Ryuk*, and *BlackCat*) systematically traverse directory file listings either forward (`A -> Z`) or reverse (`Z -> A`). The AI Name Generator automatically injects alphabetical edge prefixes:
- **Forward Traps:** `!00_credentials_backup.docx`, `00_payroll_q3.xlsx`
- **Reverse Traps:** `~zzz_database_keys.txt`, `zzz_tax_return.pdf`
This guarantees the ransomware encounters a decoy file on its very first write operation.

### 2. Multi-Format Syntactic Realism
Decoy files are not empty dummies; they are fully formatted binary files:
- **Word (`.docx`):** Built with formatted tables, security classification headers, and executive briefings.
- **Excel (`.xlsx`):** Formatted payroll spreadsheets with currency styling and live Excel formulas (`SUM`).
- **PDF (`.pdf`):** Formatted multi-column audit reports with headers, tables, and confidential watermarks.
- **Image (`.png`):** Scaled enterprise employee security clearance badges with simulated barcodes.
- **Text (`.txt`):** Structured configuration and API credential vault files.

### 3. Shannon Entropy Spike Detection
Encrypted data exhibits near-maximal randomness (Shannon entropy typically between 7.5 and 8.0 bits per byte), whereas normal documents have an entropy of 3.0 to 6.2. When a decoy is touched, the system calculates:
$$H(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$
A sharp entropy delta ($\Delta H > 2.0$) or an absolute score exceeding 7.4 immediately triggers critical isolation.

### 4. Zero-Impact Process Mitigation
Upon detection, the system accesses the offending process using `psutil`, immediately suspends execution threads to halt file encryption, and terminates the malicious process within **under 15 milliseconds**.

---

## 📁 Project Structure

```
├── ai/
│   ├── behavior_learning.py    # Process I/O burst tracking & anomaly scoring
│   ├── kmeans_model.py         # K-Means clustering for directory risk evaluation
│   └── name_generator.py       # Context-adaptive lure name generator with edge-traps
├── dashboard/
│   └── app.py                  # Streamlit SOC Dashboard (threats, inventory, reports, simulator)
├── decoy/
│   ├── decoy_generator.py      # Master decoy orchestrator & deployment engine
│   ├── docx_generator.py       # MS Word decoy document generator
│   ├── excel_generator.py      # MS Excel decoy spreadsheet generator
│   ├── image_generator.py      # Scanned badge/receipt PNG decoy generator
│   └── pdf_generator.py        # PDF decoy document generator
├── forensic/
│   ├── hashing.py              # SHA-256 / MD5 hashing & Shannon entropy calculator
│   ├── report.py               # Incident Investigation Report compiler (JSON + MD)
│   └── timeline.py             # Chronological attack evidence recorder
├── monitoring/
│   ├── access_monitor.py       # Windows Security Event ID 4663 object access monitor
│   ├── detector.py             # Central ransomware detection & process mitigation
│   └── file_monitor.py         # Real-time multi-drive file system sentinel (Watchdog)
├── test_environment/
│   ├── simulate_ransomware.py  # Multi-vector ransomware attack simulation framework
│   └── test_setup.py           # Comprehensive automated unit test suite
├── main.py                     # Unified CLI entry point
├── requirements.txt            # Project dependencies
├── run_dashboard.bat           # 1-Click launcher for Streamlit Web Dashboard
├── run_sentinel.bat            # 1-Click launcher for Background Sentinel
└── run_simulation.bat          # 1-Click launcher for Ransomware Attack Simulator
```

---

## 🚀 Prerequisites & Installation

### 1. Requirements
- **Operating System:** Windows 10 / 11 / Server (recommended for full Windows Event ID 4663 support)
- **Python:** Version 3.10, 3.11, 3.12, or 3.13

### 2. Environment Setup
Clone the repository and initialize the isolated virtual environment:

```powershell
# Navigate into repository
cd c:\Projects\Decoy_file\AI-Based-Adaptive-Decoy-File-Generation-for-Early-Ransomware-Detection

# Create virtual environment
python -m venv .venv

# Activate virtual environment
.venv\Scripts\activate

# Install required dependencies
pip install -r requirements.txt
```

---

## ⚡ Quick Start Guide

### Unified Command-Line Interface (`main.py`)

| Command | Action |
| :--- | :--- |
| `python main.py --status` | Display inventory of active decoys, integrity state, and recent alerts |
| `python main.py --deploy` | Deploy adaptive decoys to the protected environment |
| `python main.py --monitor` | Launch real-time file sentinel and ransomware detector |
| `python main.py --simulate`| Run safe end-to-end ransomware attack simulation |
| `python main.py --dashboard`| Launch Streamlit web dashboard |
| `python main.py --clean` | Safely remove all deployed decoy files |

---

## 🧪 Ransomware Simulation & Efficacy

To demonstrate early detection performance against real-world attack vectors, run the integrated simulation framework:

```powershell
python test_environment\simulate_ransomware.py --scenario encryption
```

### Empirical Test Output:
```text
================================================================================
              ADVANCED RANSOMWARE ATTACK SIMULATION FRAMEWORK
                  AI Decoy Early Detection Validation Suite
================================================================================

[*] Target Directory: test_environment
[*] Attack Scenario : ENCRYPTION

[Step 1] Verifying user documents in protected environment...
[+] Found/Created 4 genuine user files.

[Step 2] Deploying AI Adaptive Decoy Files (with Alphabetical Edge Traps)...
[+] Deployed 5 adaptive decoys.
    - 00_client_billing_records.txt [TXT]
    - admin_credentials_2026.docx [DOCX]
    - financial_audit_final.txt [TXT]
    - employee_ssn_records.txt [TXT]
    - ~zzz_banking_statements_oct.docx [DOCX]

[Step 3] Launching simulated ransomware attack process (PID: 30176)...
[*] Ransomware discovered 15 total files to encrypt.
[*] Traversing files in alphabetical sequence...
    -> Accessing: 00_client_billing_records.txt ... ALERT TRIGGERED!

================================================================================
[CRITICAL INTERCEPTION] RANSOMWARE CAUGHT BY AI DECOY CANARY!
[*] Detection Latency    : 13.24 ms
[*] Trigger Decoy File   : 00_client_billing_records.txt
[*] Offending Process ID : 30176
[*] Threat Mitigation    : SIMULATED_PROCESS_TERMINATED (PID: 30176)
[*] Incident Forensic ID : Recorded in forensic/reports/
================================================================================

================================================================================
                    ATTACK SIMULATION SUMMARY
================================================================================
[*] Total Files Checked Before Halt : 1 of 15
[*] Canary Decoys Sacrificed        : 1
[*] User Genuine Files Destroyed    : 0
[*] User File Protection Rate       : 100.0%
[*] Interception Successful         : YES (EARLY CONTAINMENT)
================================================================================
```

---

## 🔍 Forensic Incident Response

Every time a decoy file is modified, tampered with, or encrypted, the forensic engine generates an immutable **Incident Investigation Report** in `forensic/reports/` (available in both JSON and Markdown format):

```markdown
# 🛡️ Forensic Incident Investigation Report
**Report ID:** `IR-20261022-F4C54A`  
**Date/Time:** 2026-10-22 19:37:00  
**Severity:** **CRITICAL**  
**Mitigation:** `PROCESS_TERMINATED (PID: 29888, Name: simulated_ransomware.exe)`  

### Compromised Decoys Analysis
| File Name | Status | Baseline Hash | Baseline Entropy | Current Entropy | Delta |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `00_network_topology_map.txt` | **ENCRYPTED** | `51839cd464...` | 5.71 | 7.98 | +2.27 |
```

---

## 🖥️ Web Defense Dashboard (SOC)

Launch the interactive Streamlit defense dashboard:

```powershell
# Double-click run_dashboard.bat or run:
streamlit run dashboard\app.py
```

### Dashboard Capabilities:
- **Live SOC Metrics:** Real-time counters for active decoys, compromised canaries, intercepted threats, and defense status.
- **Canary Inventory:** Inspect baseline SHA-256 hashes, current entropy levels, file categories, and integrity health.
- **Chronological Timeline:** Filter real-time operational and threat events by severity (`INFO`, `WARNING`, `CRITICAL`).
- **Forensic Report Inspector:** Review and download full incident reports with single-click JSON export.
- **Integrated Attack Simulator:** Interactively launch safe simulated encryption, extension renaming, or wiping attacks from the browser to demonstrate defense efficacy.

---

## 🧪 Unit Testing & Verification

Run the comprehensive unit test suite to verify all modules and fallbacks:

```powershell
python test_environment\test_setup.py
```

**Results:**
```text
......
----------------------------------------------------------------------
Ran 6 tests in 0.257s

OK
```

---

## 👥 Contributors & Academic Attribution
- **Saiteja Reddy Telapally** ([GitHub: @telapallysaitejareddy](https://github.com/telapallysaitejareddy))
- Developed for advanced ransomware defense research and early threat detection engineering.
