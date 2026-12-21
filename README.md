# 🛡️ AI-Based Adaptive Decoy File Generation for Early Ransomware Detection

**An AI-driven cybersecurity system that learns user file activity, generates adaptive decoy files, monitors filesystem behavior, and detects potential ransomware activity at an early stage.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey)](https://www.microsoft.com/windows)
[![AI](https://img.shields.io/badge/AI-Machine%20Learning-orange)]()
[![Dashboard](https://img.shields.io/badge/Dashboard-Flask-green)]()
[![Database](https://img.shields.io/badge/Database-SQLite-blue)]()

---

## 📌 1. Project Overview

Ransomware is a major cybersecurity threat that encrypts, modifies, or damages important user files. Traditional security solutions may fail to identify unfamiliar ransomware variants at an early stage.

This project introduces an **AI-Based Adaptive Decoy File Generation System** that learns user file behavior and generates realistic decoy files in relevant locations.

The system continuously monitors file activities and detects suspicious interactions with decoy files. When potentially malicious activity is identified, it generates security alerts for further investigation.

The main objective is to identify ransomware activity as early as possible while reducing the risk of damage to genuine user files.

## 🎯 2. Project Objectives

- Learn user file activity and directory usage patterns.
- Analyze file names, extensions, paths, and activity patterns.
- Generate adaptive decoy files based on learned behavior.
- Deploy decoys in strategic locations.
- Monitor file creation, modification, deletion, and rename events.
- Detect suspicious interactions with decoy files.
- Generate security alerts for potential ransomware activity.
- Maintain file activity and security information using SQLite.
- Provide a centralized dashboard for monitoring system activity.

## ✨ 3. Key Features

### 3.1 AI-Based Behavior Learning
- Learns patterns from file activity.
- Analyzes file paths and user behavior.
- Supports behavior-based file prioritization.

### 3.2 K-Means Clustering
- Uses machine learning to analyze file and directory activity.
- Supports directory-level behavior classification.
- Helps identify locations suitable for decoy deployment.

### 3.3 Adaptive Decoy Generation
- Generates decoy files based on learned file patterns.
- Uses contextual file naming.
- Supports strategic decoy placement.
- Includes decoy deletion management.

### 3.4 Real-Time File Monitoring
- Uses the Watchdog library for filesystem event monitoring.
- Detects file creation, modification, movement, and deletion events.
- Monitors relevant directories and records activity.

### 3.5 Windows Access Monitoring
- Integrates Windows Security auditing.
- Uses Windows Security Event ID 4663 for file access monitoring.
- Supports recording file access information.

### 3.6 Ransomware Detection
- Monitors interactions with registered decoy files.
- Identifies suspicious decoy modification, deletion, and rename activity.
- Generates security alerts for investigation.

### 3.7 Flask-Based Security Dashboard
- Provides a web-based security monitoring interface.
- Displays dashboard information and system activity.
- Includes decoy management and mapping interfaces.
- Provides AI, reporting, and system-related dashboard pages.

### 3.8 Database Management
- Uses SQLite for storing file activity and related system information.
- Supports persistent event records and security monitoring.

---

## 🏗️ 4. System Architecture

The system follows a modular architecture.

```mermaid
flowchart TD
    A[User File Activity] --> B[Filesystem Monitoring]
    A --> C[Windows Access Monitoring]

    B --> D[Event Processing]
    C --> D

    D --> E[SQLite Database]

    E --> F[AI Behavior Learning]
    F --> G[K-Means Clustering]
    G --> H[File Priority Analysis]

    H --> I[Adaptive Decoy Generation]
    I --> J[Decoy File Deployment]

    J --> K[Decoy Monitoring]
    K --> L[Ransomware Detection]

    L --> M[Security Alerts]
    M --> N[Flask Security Dashboard]
```

### Architecture Components

| Component | Responsibility |
|---|---|
| Filesystem Monitor | Detects filesystem events |
| Access Monitor | Monitors Windows file access events |
| Event Processor | Handles monitoring information |
| SQLite Database | Stores activity records |
| Behavior Learning | Learns user file activity |
| K-Means Model | Performs clustering |
| File Priority Analyzer | Analyzes file activity priority |
| Decoy Generator | Creates adaptive decoy files |
| Ransomware Detector | Identifies suspicious decoy interactions |
| Flask Dashboard | Displays monitoring and security information |

---

## 📁 5. Project Structure

```text
AI-Decoy-System/
│
├── ai/
│   ├── behavior_learning.py
│   ├── file_priority_analyzer.py
│   ├── kmeans_model.py
│   └── name_generator.py
│
├── dashboard/
│   ├── app.py
│   ├── decoy_manager_routes.py
│   │
│   ├── static/
│   │   ├── css/
│   │   │   └── style.css
│   │   └── js/
│   │       └── app.js
│   │
│   └── templates/
│       ├── ai.html
│       ├── base.html
│       ├── dashboard.html
│       ├── decoy_manager.html
│       ├── decoy_mapping.html
│       ├── reports.html
│       ├── system.html
│       └── table.html
│
├── data/
│   └── file_activity.db
│
├── decoy/
│   ├── decoy_generator.py
│   └── deletion_manager.py
│
├── decoys/
│
├── forensic/
│
├── logs/
│
├── models/
│
├── monitoring/
│   ├── access_monitor.py
│   ├── detector.py
│   └── file_monitor.py
│
├── test_environment/
│
├── main.py
├── requirements.txt
└── run_project.bat
```

*Note: Some directories contain runtime-generated files or additional modules that are not included in the source listing above.*

---

## ⚙️ 6. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core application development |
| Flask | Web dashboard |
| Scikit-learn | Machine learning |
| K-Means | Clustering |
| SQLite | Database management |
| Watchdog | Filesystem monitoring |
| Windows Auditing | File access monitoring |
| HTML | Dashboard structure |
| CSS | Dashboard styling |
| JavaScript | Dashboard interactions |
| Git & GitHub | Version control |

---

## 💻 7. Installation and Setup

### Prerequisites

- Windows 10 or Windows 11
- Python 3.10 or later
- Git
- Internet connection for dependency installation

### Step 1: Clone the Repository

```bash
git clone https://github.com/telapallysaitejareddy/AI-Based-Adaptive-Decoy-File-Generation-for-Early-Ransomware-Detection.git
```

### Step 2: Navigate to the Project

```bash
cd AI-Based-Adaptive-Decoy-File-Generation-for-Early-Ransomware-Detection
```

### Step 3: Create a Virtual Environment

```bash
python -m venv venv
```

### Step 4: Activate the Environment

```bash
venv\Scripts\activate
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

---

## 🚀 8. Running the Project

The project includes a Windows batch launcher:

```bash
run_project.bat
```

The main Python entry point is:

```bash
python main.py
```

For dashboard development, the Flask application is located at:

```text
dashboard/app.py
```

Refer to the launcher and application configuration for the exact startup options and local dashboard address.

**Note:** Run monitoring components with the permissions required by Windows. Review the monitoring scope and decoy deployment locations before enabling system-wide monitoring.

---

## 🔍 9. Project Workflow

1. **User Activity Collection:** Collects relevant filesystem and access activity.
2. **Behavior Analysis:** Analyzes file usage patterns and directory activity.
3. **Machine Learning:** Applies clustering and behavior analysis.
4. **File Priority Analysis:** Identifies relevant files and locations.
5. **Decoy Generation:** Generates decoy files using learned naming patterns.
6. **Decoy Deployment:** Places decoys in selected locations.
7. **Continuous Monitoring:** Watches filesystem and access events.
8. **Threat Detection:** Identifies suspicious interactions with decoy files.
9. **Security Alerts:** Records potential security incidents.
10. **Dashboard Visualization:** Displays system information through the Flask dashboard.

---

## 🔐 10. Security Considerations

- Test the system in a controlled environment before deployment.
- Use Windows permissions responsibly.
- Do not deploy decoy files into critical system directories.
- Protect database and monitoring records.
- Review suspicious events before taking remediation actions.
- Do not assume that every file modification is ransomware activity.
- Keep backups of important genuine files.

This project is intended for cybersecurity research, academic demonstration, and controlled testing.

---

## 📊 11. Current Development Progress

The following summarizes the implementation work completed and committed to GitHub.

| Module | Progress |
|---|---|
| AI behavior learning | Implemented |
| K-Means clustering module | Implemented |
| AI name generator | Implemented |
| File priority analyzer | Added |
| Adaptive decoy generator | Updated |
| Decoy deletion manager | Added |
| Filesystem monitoring | Updated |
| Windows access monitoring | Updated |
| Ransomware detector | Added |
| Flask dashboard | Updated |
| Dashboard templates | Added |
| Dashboard CSS and JavaScript | Added |
| Main application entry point | Updated |
| Windows launcher | Added |

**Development status:** Core modules and dashboard source files have been integrated and pushed to GitHub. Full end-to-end testing, performance validation, and verification of all deployment scenarios remain separate validation tasks.

---

## 🔮 12. Future Enhancements

- Improve AI-based anomaly detection.
- Integrate Isolation Forest for suspicious activity detection.
- Improve decoy file content realism.
- Enhance entropy-based ransomware detection.
- Improve process identification and response.
- Add advanced forensic reporting.
- Introduce authentication and role-based dashboard access.
- Add notification and alert integrations.
- Conduct extensive testing against controlled ransomware simulations.

---

## 👨‍💻 13. Developer

**Sai Teja Reddy Telapally**

GitHub: [@telapallysaitejareddy](https://github.com/telapallysaitejareddy)

Project: AI-Based Adaptive Decoy File Generation for Early Ransomware Detection

---

## 📂 14. GitHub Repository

[AI-Based Adaptive Decoy File Generation for Early Ransomware Detection](https://github.com/telapallysaitejareddy/AI-Based-Adaptive-Decoy-File-Generation-for-Early-Ransomware-Detection)

---

## 📜 15. Academic Purpose

This project is developed as an academic cybersecurity project to explore artificial intelligence, machine learning, adaptive honeypot technology, filesystem monitoring, and early ransomware detection.

**© 2026 Sai Teja Reddy Telapally**
