<a id="top"></a>

# NetGuard IDS: Real-Time Intrusion Detection, 30-Second Cyberattack Forecasting & Automated Mitigation

[![Java](https://img.shields.io/badge/Java-21-orange?logo=openjdk)](https://adoptium.net/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-Backend-6DB33F?logo=springboot)](https://spring.io/projects/spring-boot)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-ML%20Service-009688?logo=fastapi)](https://fastapi.tiangolo.com/)
[![PyTorch](https://img.shields.io/badge/PyTorch-GRU%20Forecaster-EE4C2C?logo=pytorch)](https://pytorch.org/)
[![React](https://img.shields.io/badge/React-Vite%20UI-61DAFB?logo=react)](https://react.dev/)
[![MongoDB](https://img.shields.io/badge/MongoDB-Database-47A248?logo=mongodb)](https://www.mongodb.com/)
[![Dataset](https://img.shields.io/badge/Dataset-NF--UNSW--NB15--v3-blueviolet)](https://staff.itee.uq.edu.au/marius/NIDS_datasets/)
[![License](https://img.shields.io/badge/License-MIT-blue)](LICENSE)

`Real-Time Network Intrusion Detection • 30-Second GRU Cyberattack Forecasting • OS-Level Firewall Mitigation`

---

## Table of Contents

- [Introduction](#introduction)
- [Motivation](#motivation)
- [Objectives](#objectives)
- [Installation & Setup](#installation--setup)
- [Literature Survey](#literature-survey)
- [Implemented System](#implemented-system)
- [Software Requirements Specification](#software-requirements-specification)
- [System Design](#system-design)
- [Implementation](#implementation)
- [Testing](#testing)
- [Results & Discussion](#results--discussion)
- [Conclusion](#conclusion)
- [References](#references)
- [Appendix](#appendix)

---

## Introduction

Modern enterprise and campus networks face continuous threats from automated reconnaissance scans, Denial-of-Service (DoS/DDoS) floods, exploits, fuzzers, and backdoors. Traditional signature-based Intrusion Detection Systems (IDS) can only identify known attack payloads *after* malicious packets have already saturated the network or compromised a host.

**NetGuard IDS** is a full-stack, AI-powered Network Intrusion Detection and Cyberattack Forecasting platform designed to close both the detection and reaction gaps. Instead of relying solely on static rules, NetGuard IDS captures live bidirectional network flows using **NFStream**, classifies individual flows in real time using a **Random Forest** classifier trained on the **UQ NetFlow v3 (`NF-UNSW-NB15-v3`)** 15-feature schema, and forecasts impending attack probability 30 seconds ahead using a **PyTorch GRU** temporal neural network. When high-risk activity is detected, security operators receive an instant Early Warning banner over WebSockets and can enforce one-click OS-level IP blocking directly through Windows Defender Firewall (`netsh`) or Linux `iptables`.

---

## Motivation

Network attacks such as port scanning (`Reconnaissance`) frequently act as the precursor phase to full-scale `DoS` floods and targeted `Exploits`. Waiting until a server becomes unresponsive leads to prolonged downtime and data exposure. However, purely reactive blocking or aggressive rate limiting can accidentally disrupt legitimate users.

Combining **flow-level machine learning classification** with **short-horizon temporal forecasting** allows defenders to spot pre-attack behavioural anomalies—such as sudden TCP SYN spikes and destination port fan-out—seconds before an attack escalates. Building this pipeline into a lightweight, full-stack web dashboard with real OS firewall enforcement makes proactive threat defence practical even on standard consumer hardware.

---

## Objectives

- To capture live bidirectional network traffic across host and virtual network interfaces using **NFStream** and **Npcap** and map packet flows to the 15-feature **UQ NetFlow v3** schema.
- To train and serve a **Random Forest** multi-class classifier (Track A) on **`NF-UNSW-NB15-v3`** capable of distinguishing `Benign` traffic from 9 malicious categories (`Analysis`, `Backdoor`, `DoS`, `Exploits`, `Fuzzers`, `Generic`, `Reconnaissance`, `Shellcode`, and `Worms`).
- To design a **PyTorch GRU** time-series forecaster (Track B) operating on rolling 5-second traffic windows to predict cyberattack probability 30 seconds ahead with explainable risk drivers.
- To build a real-time **Spring Boot + React + MongoDB** security operations dashboard with WebSocket streaming, offline CSV batch analysis, historical audit reports, and approval-based JWT role-based access control.
- To integrate an active **OS-level Firewall Mitigation Module** (`netsh advfirewall` / `iptables`) synchronized with the ML capture engine and validate the complete pipeline end-to-end using controlled `nmap` and `hping3` simulations from **Ubuntu (WSL 2)**.

---

## Installation & Setup

### Prerequisites

Install the following software before running NetGuard IDS:

- **Java 21 (JDK 21)** and **Apache Maven 3.9+**
- **IntelliJ IDEA** (Community or Ultimate Edition — for running the Spring Boot backend)
- **Python 3.10+** (`pip` and `venv`)
- **Node.js 18+** and **npm**
- **MongoDB Community Server** (running on `localhost:27017`)
- **[Npcap](https://npcap.com/)** *(Windows only — enable "Install Npcap in WinPcap API-compatible Mode" during setup)*
- **WSL 2 (Ubuntu)** *(Optional — recommended for single-laptop live attack simulation using `nmap` and `hping3`)*

### 1. Clone the Repository

```bash
git clone [https://github.com/AyushR64/netguard-app.git](https://github.com/AyushR64/netguard-app.git)
cd netguard-app
```

### 2. Start MongoDB

```bat
# Windows (Administrator terminal)
net start MongoDB
```

```bash
# Linux
sudo systemctl start mongod
```

### 3. Set Up & Run the Python ML & Capture Service (Port 8000)

> **Windows Note:** Open Git Bash or PowerShell using **Run as administrator** so NFStream can capture live packets via Npcap.

```bash
cd ml-service
python -m venv venv

# Windows (Git Bash)
source venv/Scripts/activate

# Install dependencies
pip install -r requirements.txt

# Start FastAPI server
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

Wait until the terminal displays `ML Engine ready on port 8000.`

### 4. Set Up & Run the Spring Boot Backend (Port 8080)

> **Windows Note:** Spring Boot must run with **Administrator privileges** so it can execute Windows Defender Firewall (`netsh advfirewall`) rules when blocking or unblocking IPs.

#### Option A: Running in IntelliJ IDEA (Recommended)

1. Close IntelliJ IDEA if it is already open, then right-click the **IntelliJ IDEA** shortcut and select **Run as administrator**.
2. Click **File → Open** and select the `backend-springboot` folder (or its `pom.xml` file as a Maven project).
3. Ensure Project SDK is set to **Java 21** (**File → Project Structure → Project SDK**) and wait for IntelliJ to finish syncing Maven dependencies.
4. Verify `src/main/resources/application.properties` points to your local MongoDB (`mongodb://localhost:27017`) and FastAPI ML service (`http://127.0.0.1:8000`).
5. Open the main Spring Boot application class (`NetguardApplication.java`) and click the green **Run** (`▶`) button to start the server on port `8080`.

#### Option B: Running via Terminal (Lightweight Mode)

If you want to conserve RAM during live presentations on an 8 GB machine, you can close IntelliJ IDEA and start Spring Boot from an **Administrator PowerShell / Git Bash** window:

```bash
cd backend-springboot
mvn spring-boot:run
```

### 5. Set Up & Run the React Dashboard Frontend (Port 5173)

```bash
cd frontend-react
npm install
npm run dev
```

Open **`http://localhost:5173`** in your browser:

- **First-User Admin Bootstrap (Zero Default Passwords):** On a fresh MongoDB database (`users` count = `0`), the Login page automatically switches to **First-Time Setup** (`GET /api/auth/bootstrap-status`). The very first account registered is automatically approved as the primary **`ADMIN`**.
- **Public Analyst Registration & Approval:** Every subsequent sign-up is locked to the **`ANALYST`** role with **`PENDING`** status and cannot sign in until an **`ADMIN`** approves the request under **Access Control** (`/users`), where administrators can also promote/demote roles, revoke access, or permanently remove accounts.

---

### Live Attack Simulation Setup (Ubuntu on WSL 2)

To safely test live detection, 30-second forecasting, and firewall blocking on a single Windows laptop (including 8 GB RAM systems):

```powershell
# In Administrator PowerShell — install Ubuntu on WSL 2
wsl --install -d Ubuntu

# Optional (recommended for 8 GB RAM laptops): cap WSL memory to 1 GB
@"
[wsl2]
memory=1GB
processors=2
"@ | Set-Content -Encoding ascii "$env:USERPROFILE\.wslconfig"
wsl --shutdown
```

Launch Ubuntu (`wsl -d Ubuntu`), install `nmap` and `hping3`, and fetch your Windows host gateway IP:

```bash
sudo apt update && sudo apt install -y nmap hping3

# Identify attacker (WSL) and target (Windows host) IPs
echo "WSL Attacker IP : $(hostname -I | awk '{print $1}')"
WIN_IP=$(ip route show | grep -i default | awk '{print $3}')
echo "Windows Host IP : $WIN_IP"
```

### Controlled Test Commands (Run from Ubuntu WSL)

Select **`vEthernet (WSL (Hyper-V firewall))`** in NetGuard IDS (**Live & Forecast**), click **Start Monitoring**, wait 10–15 seconds for a `LOW` baseline, and run:

```bash
# Normal Benign Baseline Traffic (stays LOW with green Benign rows)
for i in {1..20}; do
  curl -s -o /dev/null -w "Request $i -> HTTP %{http_code}\n" http://$WIN_IP:8080/api/auth/bootstrap-status
  sleep 0.5
done
```

```bash
# TCP SYN Port Scan (triggers Reconnaissance + Early Warning Banner)
sudo nmap -sS -T4 --max-retries 1 -p 1-1500 $WIN_IP
```

```bash
# Controlled TCP SYN Burst on port 8080 (triggers DoS / Elevated SYN Ratio)
sudo hping3 -S -p 8080 -i u10000 -c 300 $WIN_IP
```

```bash
# Verify OS firewall blocking after clicking "Block IP" in the dashboard (expect 100% packet loss)
sudo hping3 -S -p 8080 -c 5 $WIN_IP
```

---

## Literature Survey

**[1] Standardized NetFlow Feature Sets for NIDS (Sarhan et al., 2021–2022):** Research by the University of Queensland demonstrated that traditional NIDS benchmarks suffer from incompatible feature schemas across datasets. By converting benchmark captures such as UNSW-NB15, BoT-IoT, ToN-IoT, and CSE-CIC-IDS2018 into standardized NetFlow v2/v3 flow records, machine learning classifiers generalize more consistently across real-world network telemetry.

**[2] Flow-Based Intrusion Detection Using Random Forests (Moustafa & Slay, 2015; Breiman, 2001):** Studies evaluating tree ensembles against classical classifiers (SVM, Naïve Bayes, KNN, Logistic Regression) on UNSW-NB15 consistently show that Random Forest achieves strong multi-class detection accuracy with low inference latency and high resilience to noisy flow statistics, making it well suited for real-time flow classification.

**[3] Temporal Deep Learning for Cyberattack Forecasting (Cho et al., 2014; Hochreiter & Schmidhuber, 1997):** Recurrent architectures such as Gated Recurrent Units (GRU) and Long Short-Term Memory (LSTM) networks model sequential dependencies across time-windowed network traffic metrics. GRUs offer comparable sequence-modeling performance to LSTMs with fewer parameters and faster CPU inference, enabling lightweight rolling-window attack forecasting.

**[4] Real-Time Flow Extraction with NFStream (Aouini & Pekar, 2022):** NFStream provides a Pythonic, high-performance network data analysis framework that transforms raw live packets or PCAP traces directly into bidirectional flow feature vectors, bridging the gap between offline dataset training and live production packet inspection.

---

## Implemented System

```text
Live Network Traffic (Wi-Fi / vEthernet WSL / VirtualBox NIC)
        │
        ▼
┌─────────────────────────────────────────────────────────┐
│        Python ML & Capture Service (FastAPI :8000)      │
│  • NFStream + Npcap live bidirectional flow extraction  │
│  • Track A: Random Forest multi-class flow detector     │
│  • Track B: PyTorch GRU 30-second ahead forecaster      │
│  • Active blocklist sync (/firewall/sync) & telemetry   │
└───────────────────────────┬─────────────────────────────┘
                            │ REST Webhook (HTTP/1.1)
                            ▼
┌─────────────────────────────────────────────────────────┐       ┌──────────────────────────┐
│        Spring Boot Backend API (Java 21 :8080)          │◄─────►│   MongoDB (:27017)       │
│  • JWT Auth + First-User Bootstrap + Approval RBAC      │       │   • Flow Alerts          │
│  • WebSocket real-time alert & forecast broadcaster     │       │   • Forecast Snapshots   │
│  • OS Firewall Manager (netsh advfirewall / iptables)   │       │   • IP Blocklist & Users │
└───────────────────────────┬─────────────────────────────┘       └──────────────────────────┘
                            │ REST API + WebSocket
                            ▼
┌─────────────────────────────────────────────────────────┐
│           React Security Dashboard (Vite :5173)         │
│  • Overview KPIs & Charts    • Live & 30s Forecast UI   │
│  • Offline CSV Analyzer      • Historical Reports       │
│  • One-Click Firewall UI     • Access Control           │
└─────────────────────────────────────────────────────────┘
```

### Description of the Implemented System

NetGuard IDS is structured as a decoupled three-tier microservices architecture separating packet intelligence, enterprise backend orchestration, and analyst visualization:

1. **Live Packet Capture & Flow Extraction:** When monitoring starts on a chosen network interface, NFStream sniffs live packets via Npcap and aggregates bidirectional flows using a 5-second idle timeout. Each expired flow is converted into the 15 numerical `NF-UNSW-NB15-v3` features (protocol, source/destination ports, flow duration, byte/packet counts, TCP flag bitmasks, inter-arrival times, and longest/shortest packet lengths).
2. **Dual-Track Machine Learning Inference:**
   - **Track A (Flow Detector):** Scales each flow with `flow_scaler.joblib` and runs `rf_detector.joblib` to classify the flow across the 10 UNSW-NB15 classes (`Benign` + 9 attack categories), calibrating half-open TCP SYN probes to minimize false positives on normal HTTPS browsing while reliably catching active port scans.
   - **Track B (30-Second Forecaster):** Aggregates live traffic into 5-second summary buckets (flow count, unique destination ports, SYN ratio, RST ratio, and malicious flow count) over a 12-bucket (60-second) rolling window. The PyTorch `AttackForecasterGRU` model combined with live behavioural telemetry computes the upcoming 30-second attack probability, risk tier (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), likely next category, and top risk drivers.
3. **Real-Time Alerting, Persistence & Mitigation:** FastAPI forwards detections and 5-second forecast updates to Spring Boot, which persists records into MongoDB and broadcasts them to connected React clients over WebSockets. Clicking **Block IP** triggers Spring Boot's firewall service to add a host-level `NetGuard_Block_<IP>` rule via `netsh advfirewall` (Windows) or `iptables` (Linux) and synchronizes the active blocklist to FastAPI (`/firewall/sync`), immediately dropping subsequent traffic, suppressing repeated blocked-IP alerts, and resetting the forecast window to baseline.

---

## Software Requirements Specification

### Overview of SRS

This Software Requirements Specification defines the functional capabilities, latency targets, and platform dependencies required to deploy and operate NetGuard IDS reliably across local development and lab environments.

### Functional Requirements

- Capture live network packets from user-selected host or virtual interfaces without requiring external hardware taps.
- Classify bidirectional network flows in real time into `Benign` or 9 multi-class cyberattack categories with confidence scores.
- Compute and stream a rolling 30-second cyberattack probability forecast every 5 seconds with explainable risk drivers.
- Display real-time **Early Warning** alerts when forecasted attack probability crosses the `70%` (`HIGH`) and `90%` (`CRITICAL`) thresholds.
- Allow authenticated administrators to block and unblock offending IPv4 addresses at the OS firewall level, synchronize active blocklists with the ML service, and persist rule states in MongoDB.
- Enforce approval-based Role-Based Access Control (first-user `ADMIN` bootstrap, `PENDING` public `ANALYST` sign-ups, admin approval/rejection, role promotion/demotion, access revocation, and account removal).
- Support offline batch analysis of uploaded NetFlow v3 `.csv` files with category breakdowns and searchable historical reports.

### Non-Functional Requirements

- **Low Latency:** Update the rolling attack forecast window every **5 seconds** and stream live detections to the UI immediately upon flow expiration.
- **Resource Efficiency:** Operate smoothly alongside WSL 2 attack simulation on an **8 GB RAM** Windows laptop.
- **Security:** Protect backend management, monitoring, and firewall endpoints using stateless **JWT authentication**, BCrypt password hashing, and zero hardcoded default credentials.
- **Cross-Platform Mitigation:** Support both Windows Defender Firewall (`netsh advfirewall`) and Linux (`iptables`) rule management.

### Software and Hardware Requirements

- **Operating System:** Windows 10/11 (64-bit) or Linux (Ubuntu 22.04/24.04/26.04)
- **Processor:** Dual-core / Quad-core x86_64 CPU (e.g., Intel Core i5 12th Gen or equivalent)
- **Memory (RAM):** Minimum 8 GB RAM recommended (16 GB for simultaneous heavy VMs)
- **Software Stack:** JDK 21, Maven, IntelliJ IDEA, VS Code, Python 3.10+, Node.js 18+, MongoDB, Npcap, and WSL 2 (Ubuntu) with `nmap`/`hping3` for testing

---

## System Design

### Architecture Layers

- **Presentation Layer (React + Vite):** Provides six modular views — **Overview**, **Live & Forecast**, **CSV Analyzer**, **Reports**, **Firewall**, and **Access Control** — subscribing to live WebSocket topics for instant chart and table updates.
- **Application & Mitigation Layer (Spring Boot + MongoDB):** Handles JWT user authentication, first-user bootstrap and admin approval workflows, REST API orchestration, WebSocket message brokering, MongoDB persistence for alerts/forecasts/blocklists, and native OS process execution for Windows Defender Firewall / `iptables` rules.
- **Intelligence & Capture Layer (FastAPI + NFStream + PyTorch + Scikit-learn):** Interfaces directly with host network adapters via Npcap/NFStream, extracts the 15 `NF-UNSW-NB15-v3` flow statistics, runs dual-track ML inference (Random Forest + GRU), and serves both real-time webhook events and batch CSV predictions.

### Data Flow / Activity Workflow

```text
[Select Adapter & Start Monitoring]
                │
                ▼
    [NFStream Sniffs Live Packets]
                │
                ▼
   [Extract 15 NetFlow v3 Flow Features]
                │
       ┌────────┴────────┐
       ▼                 ▼
[Track A: Random Forest] [Rolling 5s Window Buffer (12x10)]
       │                 │
       ▼                 ▼
[Flow Alert + Score]    [Track B: PyTorch GRU Forecaster]
       │                 │
       └────────┬────────┘
                ▼
  [Spring Boot Webhook -> MongoDB + WebSocket]
                │
                ▼
  [React Dashboard + Early Warning Banner]
                │
      (If Threat Confirmed)
                ▼
 [Click "Block IP" -> netsh / iptables + /firewall/sync]
```

### Dataset & Feature Schema (`NF-UNSW-NB15-v3`)

NetGuard IDS is trained on **`NF-UNSW-NB15-v3`**, the University of Queensland standardized **NetFlow v3** release of the **UNSW-NB15** intrusion detection benchmark. Using a single continuous network capture preserves clean temporal ordering via `FLOW_START_MILLISECONDS` for 5-second rolling GRU forecasting windows, while staying **schema-compatible** with the rest of the UQ NetFlow v3 suite (`NF-ToN-IoT-v3`, `NF-BoT-IoT-v3`, and `NF-CSE-CIC-IDS2018-v3`).

#### 15 Input Model Features (`ml-service/artifacts/feature_config.json`)

| Feature Group | Exact NetFlow v3 Columns | Role in Threat Detection |
| :--- | :--- | :--- |
| **Protocol & Ports (3)** | `PROTOCOL`, `L4_SRC_PORT`, `L4_DST_PORT` | Identifies transport protocol (TCP/UDP/ICMP) and targeted service ports or port-scan fan-out |
| **Flow Duration & Volume (5)** | `FLOW_DURATION_MILLISECONDS`, `IN_BYTES`, `OUT_BYTES`, `IN_PKTS`, `OUT_PKTS` | Separates short bursty scans/floods from normal bidirectional application sessions |
| **TCP Flag Bitmasks (3)** | `TCP_FLAGS`, `CLIENT_TCP_FLAGS`, `SERVER_TCP_FLAGS` | Captures half-open SYN scans, SYN floods, and abnormal RST/FIN patterns |
| **Inter-Arrival Timing (2)** | `SRC_TO_DST_IAT_AVG`, `DST_TO_SRC_IAT_AVG` | Detects automated, machine-speed probing and high-frequency packet bursts |
| **Packet Size Bounds (2)** | `LONGEST_FLOW_PKT`, `SHORTEST_FLOW_PKT` | Distinguishes minimal header-only probes from standard payload-carrying flows |

#### Timestamp, Labels & Target Classes

- **Temporal Grouping Column:** `FLOW_START_MILLISECONDS` (used to construct chronological 5-second rolling `12×10` tensors for the PyTorch GRU forecaster)
- **Label Columns:** Binary `Label` (`0` = Benign, `1` = Attack) and Multi-Class `Attack`
- **Target Classes (10):** `Benign`, `Analysis`, `Backdoor`, `DoS`, `Exploits`, `Fuzzers`, `Generic`, `Reconnaissance`, `Shellcode`, `Worms`

---

## Implementation

### Project Directory Structure

```text
netguard-app/
├── ml-service/
│   ├── app/
│   │   ├── main.py              # FastAPI routes (/interfaces, /monitor/start, /monitor/stop, /firewall/sync, /predict)
│   │   ├── inference.py         # InferenceEngine (Random Forest + AttackForecasterGRU)
│   │   └── capture.py           # Live NFStream sniffer & 5-second rolling window aggregator
│   ├── artifacts/               # rf_detector.joblib, gru_forecaster.pt, scalers, feature_config.json, model_metrics.json
│   └── requirements.txt
├── backend-springboot/
│   ├── src/main/java/           # Controllers, Services, Repositories, JWT Security, WebSocket, Firewall, RestClientConfig
│   ├── src/main/resources/      # application.properties
│   └── pom.xml
└── frontend-react/
    ├── src/                     # Overview, LiveMonitor, CsvAnalyzer, Reports, Firewall, Users (Access Control)
    └── package.json
```

### Lab Network Topology (Single-Laptop WSL 2 Setup)

```text
┌───────────────────────────┐             vEthernet (WSL)            ┌─────────────────────────────────┐
│  Ubuntu 26.04 (WSL 2 VM)  │ ─── nmap -sS / hping3 -S probes ─────► │   Windows 11 Host (NetGuard)    │
│  RAM Cap: 1 GB            │      (172.27.x.x -> 172.27.32.1)       │   • NFStream + Npcap Capture    │
│  Tools: nmap, hping3      │ ◄── Blocked by NetGuard_Block_<IP> ─── │   • FastAPI (:8000)             │
└───────────────────────────┘                                        │   • Spring Boot in IntelliJ     │
                                                                     │   • MongoDB (:27017) & UI (:5173) │
                                                                     └─────────────────────────────────┘
```

### Module Descriptions

- **Live Packet Capture Module (`capture.py`):** Enumerates host network adapters via Npcap (Windows) or `psutil` (Linux/macOS), launches a background `NFStreamer` capture thread when `/monitor/start` is called, maps live flow attributes to the 15 `NF-UNSW-NB15-v3` features, filters out already-blocked IPs synced via `/firewall/sync`, and feeds completed flows into both Track A and the 5-second rolling window buffer.
- **Flow Detection Module (`inference.py` — Track A):** Standardizes live and CSV flow vectors using `flow_scaler.joblib` and runs multi-class probability inference with `rf_detector.joblib`. To prevent benign encrypted browsing from raising false alarms while preserving sensitivity to active TCP SYN scans (`nmap -sS` / `hping3 -S`), half-open SYN probes (`CLIENT_TCP_FLAGS` in `{2, 6}`) use combined non-benign probability (`1 - P(Benign)`).
- **30-Second Attack Forecasting Module (`inference.py` — Track B):** Maintains a `(12, 10)` rolling window of the last 60 seconds (twelve 5-second buckets). `AttackForecasterGRU` outputs an attack risk probability and predicted next attack category over the next 30 seconds, paired with live telemetry safeguards (`unique_ports`, `syn_ratio`, `flow_count`), idle-baseline dampening, and human-readable risk drivers.
- **OS Firewall & Access Control Modules (Spring Boot):** Exposes admin-protected REST endpoints to block/unblock IPv4 addresses (`netsh advfirewall` on Windows, `iptables` on Linux) and sync active blocklists to FastAPI, alongside JWT authentication, first-user `ADMIN` bootstrap, and `PENDING` → `APPROVED` / `REJECTED` user management.

---

## Testing

### Test Plan and Test Cases

| Test ID | Scenario | Input / Action | Expected Result | Status |
| :--- | :--- | :--- | :--- | :---: |
| **TC-01** | First-User Bootstrap & RBAC | Register first user on empty DB, then register second user | First user becomes approved `ADMIN`; second user stays `ANALYST` (`PENDING`) until approved in **Access Control** | Pass |
| **TC-02** | Service & Adapter Discovery | Start FastAPI & IntelliJ IDEA (Spring Boot) as Admin; open `/live-monitor` | **WebSocket: Connected**; host adapters including `vEthernet (WSL)` appear in dropdown | Pass |
| **TC-03** | Normal Benign Baseline | Run 20 normal `curl` HTTP requests to Windows host port `8080` | Flows classified as green **`Benign` (92.1% confidence)**; forecast stays below warning threshold and returns to `0% (LOW)` | Pass |
| **TC-04** | Live Port Scan Detection | Run `sudo nmap -sS -T4 --max-retries 1 -p 1-1500 <WIN_IP>` from WSL | WSL source IP flagged in red (`Reconnaissance` / `DoS`) with **Block IP** button | Pass |
| **TC-05** | 30-Second Early Warning | Sustain port fan-out & 100% SYN ratio during `nmap` scan | Forecast spikes to `99.8% (CRITICAL)`; red **EARLY WARNING** banner lists port fan-out & SYN drivers | Pass |
| **TC-06** | OS Firewall Enforcement | Click **Block IP** on WSL attacker row; verify via `netsh` and `hping3 -c 5` | Rule `NetGuard_Block_<IP>` created in Windows Firewall; `hping3` reports **`100% packet loss`**; forecast resets to `0% (LOW)` | Pass |
| **TC-07** | Unblock & Recovery | Click **Unblock** on **Firewall** page; re-run `hping3 -c 3` | OS rule removed; `hping3` receives `flags=SA` replies (`0% packet loss`) | Pass |
| **TC-08** | Batch CSV Analysis | Upload NetFlow v3 `.csv` on **CSV Analyzer** | Returns total/attack/normal counts, average confidence, and category breakdown | Pass |

---

## Results & Discussion

### Model Evaluation Summary (`ml-service/artifacts/model_metrics.json`)

Three candidate classifiers were benchmarked on **`NF-UNSW-NB15-v3`** for Track A alongside the PyTorch GRU temporal model for Track B. **Random Forest** was selected for deployment because it achieved the highest overall accuracy (**97.13%**) and F1-score (**97.21%**) with **100.0% attack recall**, while the **GRU Forecaster** achieved **98.94% accuracy**, **99.47% F1-score**, and **0.952 ROC-AUC** for 30-second ahead forecasting:

| Model | Task Track | Dataset Schema | Accuracy | Precision | Recall | F1-Score | Additional Metric |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Random Forest** *(Deployed)* | Track A — Flow Detection | `NF-UNSW-NB15-v3` (15 features) | **97.13%** | 97.56% | 97.13% | **97.21%** | Attack Recall: **100.0%** |
| **MLP Neural Network** | Track A — Benchmark | `NF-UNSW-NB15-v3` (15 features) | 96.77% | 96.72% | 96.77% | 96.56% | Attack Recall: 99.21% |
| **Decision Tree** | Track A — Benchmark | `NF-UNSW-NB15-v3` (15 features) | 96.58% | 97.07% | 96.58% | 96.73% | Attack Recall: 100.0% |
| **GRU Forecaster** *(Deployed)* | Track B — 30s Forecasting | Rolling 5s Buckets (`12×10`) | **98.94%** | 99.10% | 99.83% | **99.47%** | ROC-AUC: **95.20%** |

### Live Detection & Firewall Verification

- **Benign Traffic Validation:** Sending normal HTTP requests from Ubuntu WSL (`172.27.37.133`) to the Windows host (`172.27.32.1:8080`) yielded consistent green **`Benign` (92.1% confidence)** rows with no false-positive early warnings and a clean `0% (LOW)` baseline upon completion.
- **Pre-Block Threat Verification:** Launching `sudo nmap -sS -T4 --max-retries 1 -p 1-1500 172.27.32.1` and `sudo hping3 -S -p 8080 -i u10000 -c 300 172.27.32.1` produced 77–126 flows per 5-second bucket, 47–69 unique destination ports, and a `100.0%` SYN ratio. NetGuard IDS raised a **CRITICAL (`99.8%`) Early Warning** predicting `Reconnaissance` and streamed live attack detections to the dashboard.
- **Post-Block Verification:** Clicking **Block IP** registered `NetGuard_Block_172_27_37_133` in Windows Defender Firewall (`RemoteIP: 172.27.37.133/32`) and synced the IP to FastAPI via `/firewall/sync`. Re-running `sudo hping3 -S -p 8080 -c 5 172.27.32.1` confirmed **`5 packets transmitted, 0 packets received, 100% packet loss`**, while blocked-IP probes were suppressed from the live threat queue and the rolling forecast immediately returned to **`0% (LOW)`**.

### Detection Scope & Limitations

Because NetGuard IDS operates on **NetFlow v3 metadata** rather than Deep Packet Inspection (DPI), it remains fast and privacy-preserving even on encrypted TLS 1.3 / QUIC traffic, with clear architectural boundaries:

- **Strongest Coverage:** Network- and transport-layer behavioural threats — port scans (`Reconnaissance`), volumetric/SYN floods (`DoS`), rapid service probing (`Fuzzers`), and bursty exploit traffic (`Exploits`).
- **Complementary Controls Needed in Production:** Application-layer payload attacks embedded in valid HTTPS bodies (such as SQL Injection or XSS, handled by a **WAF**), host-level malware/ransomware (handled by an **EDR / HIDS**), and randomly spoofed source floods (`hping3 --rand-source`, where NetGuard still raises a `CRITICAL` early warning but single-IP blocking cannot stop forged addresses).

### Dashboard Screenshots

> Save your screenshots inside `docs/screenshots/` to display them on GitHub.

| Live Monitor & 30-Second Early Warning | Firewall & OS IP Blocklist |
| :---: | :---: |
| ![Live Monitor](docs/screenshots/live-monitor.png) | ![Firewall Page](docs/screenshots/firewall.png) |

---

## Conclusion

NetGuard IDS demonstrates an end-to-end, real-time cyber defence pipeline combining live NetFlow v3 packet capture (**NFStream**), flow-level multi-class threat classification (**Random Forest** — 97.13% accuracy, 100% attack recall), 30-second ahead temporal risk forecasting (**PyTorch GRU** — 98.94% accuracy, 0.952 ROC-AUC), approval-based access control, and active OS-level firewall enforcement (**Windows Defender Firewall / `iptables`**). Validated through controlled WSL 2 benign, `nmap`, and `hping3` simulations, the system accurately separates normal traffic from reconnaissance and SYN burst attacks, generates explainable early warnings over WebSockets, and enforces `100%` packet blocking against offending sources without disrupting legitimate host connectivity.

---

## References

1. Sarhan, M., Layeghy, S., Moustafa, N., & Portmann, M. (2022). *Towards a Standard Feature Set for Network Intrusion Detection System Datasets.* Mobile Networks and Applications (MONET), Springer.
2. Moustafa, N., & Slay, J. (2015). *UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems (UNSW-NB15 Network Data Set).* Military Communications and Information Systems Conference (MilCIS), IEEE.
3. Aouini, Z., & Pekar, A. (2022). *NFStream: A Flexible Network Data Analysis Framework.* Computer Networks, Vol. 204, Elsevier.
4. Breiman, L. (2001). *Random Forests.* Machine Learning, Vol. 45, No. 1, pp. 5–32, Springer.
5. Cho, K., van Merriënboer, B., Gulcehre, C., Bahdanau, D., Bougares, F., Schwenk, H., & Bengio, Y. (2014). *Learning Phrase Representations using RNN Encoder–Decoder for Statistical Machine Translation.* Proceedings of EMNLP.
6. Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization (CICIDS2017).* Proceedings of ICISSP.

---

## Appendix

### Glossary

- **IDS (Intrusion Detection System):** A security system that monitors network traffic for suspicious activity and alerts administrators when threats are detected.
- **Bidirectional Network Flow:** A summary record grouping packets exchanged between a source and destination 5-tuple (`Src IP`, `Dst IP`, `Src Port`, `Dst Port`, `Protocol`) over a time window.
- **NetFlow v3 (`NF-UNSW-NB15-v3`):** A standardized flow feature schema (introduced by the University of Queensland) enabling consistent ML training across diverse NIDS datasets.
- **Random Forest:** An ensemble supervised learning algorithm combining multiple decision trees to classify flows with high accuracy and resistance to overfitting.
- **GRU (Gated Recurrent Unit):** A recurrent neural network architecture designed to capture sequential temporal patterns (such as rolling 5-second network traffic bursts) with lower computational overhead than LSTMs.
- **TCP SYN Scan (`nmap -sS`):** A half-open reconnaissance scan that sends TCP `SYN` packets across multiple destination ports without completing the 3-way handshake.
- **SYN Burst / Flood (`hping3 -S`):** Rapid transmission of TCP `SYN` packets toward a target port to exhaust connection queues and degrade service availability.
- **Port Fan-Out:** A high count of distinct destination ports contacted by a source within a short interval—a primary behavioural indicator of reconnaissance scanning.
- **WebSocket:** A full-duplex communication protocol enabling the Spring Boot server to push real-time alerts and forecast updates to the React dashboard without polling.

### Description of Tools & Technologies Used

- **IntelliJ IDEA & VS Code:** Primary IDEs used to develop, debug, and run the Java Spring Boot backend, Python FastAPI ML service, and React frontend.
- **Python, FastAPI & Uvicorn:** High-performance asynchronous web framework serving the ML inference and packet capture microservice.
- **NFStream & Npcap:** Real-time packet sniffing and bidirectional NetFlow feature extraction engine on Windows and Linux.
- **Scikit-learn & PyTorch:** Machine learning and deep learning libraries powering the Random Forest detector and GRU 30-second forecaster.
- **Java 21 & Spring Boot:** Enterprise backend handling REST APIs, JWT security, WebSocket streaming, and OS firewall command execution.
- **MongoDB:** NoSQL document database persisting detected flow alerts, forecast history, user accounts, and firewall rules.
- **React.js & Vite:** Component-based frontend framework rendering interactive live charts, tables, and management consoles.
- **WSL 2 (Ubuntu), `nmap` & `hping3`:** Lightweight Linux subsystem and network testing utilities used for safe, authorized local threat simulation.

### Contributors

- **[Ayush R](https://github.com/AyushR64)**
- **[Bhavith S](https://github.com/bhavi-th)**
- **[K Varun](https://github.com/k-varu)**
- **[Shashi Kumar A](https://github.com/shashi-kumar-hub)**

### License & Ethical Use Disclaimer

This project is released under the **MIT License**. All active network scanning and traffic-generation commands (`nmap`, `hping3`) documented here are strictly intended for authorized testing on your own local machine or isolated lab environments.

[Back to Top](#top)
