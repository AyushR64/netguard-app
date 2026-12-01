<a id="top"></a>

# NetGuard IDS: Real-Time Intrusion Detection, 30-Second Cyberattack Forecasting & Automated Mitigation

[![Java](https://img.shields.io/badge/Java-21-orange?logo=openjdk)](https://adoptium.net/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-Backend-6DB33F?logo=springboot)](https://spring.io/projects/spring-boot)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-ML%20Service-009688?logo=fastapi)](https://fastapi.tiangolo.com/)
[![PyTorch](https://img.shields.io/badge/PyTorch-GRU%20Forecaster-EE4C2C?logo=pytorch)](https://pytorch.org/)
[![React](https://img.shields.io/badge/React-Vite%20UI-61DAFB?logo=react)](https://react.dev/)
[![MongoDB](https://img.shields.io/badge/MongoDB-Database-47A248?logo=mongodb)](https://www.mongodb.com/)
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

**NetGuard IDS** is a full-stack, AI-powered Network Intrusion Detection and Cyberattack Forecasting platform designed to close both the detection and reaction gaps. Instead of relying solely on static rules, NetGuard IDS captures live bidirectional network flows using **NFStream**, classifies individual flows in real time using a **Random Forest** classifier trained on **UQ NetFlow v3** features, and forecasts impending attack probability 30 seconds ahead using a **PyTorch GRU** temporal neural network. When high-risk activity is detected, security operators receive an instant Early Warning banner over WebSockets and can enforce one-click OS-level IP blocking directly through Windows Defender Firewall (`netsh`) or Linux `iptables`.

---

## Motivation

Network attacks such as port scanning (`Reconnaissance`) frequently act as the precursor phase to full-scale `DoS` floods and targeted `Exploits`. Waiting until a server becomes unresponsive leads to prolonged downtime and data exposure. However, purely reactive blocking or aggressive rate limiting can accidentally disrupt legitimate users.

Combining **flow-level machine learning classification** with **short-horizon temporal forecasting** allows defenders to spot pre-attack behavioural anomalies—such as sudden TCP SYN spikes and destination port fan-out—seconds before an attack escalates. Building this pipeline into a lightweight, full-stack web dashboard with real OS firewall enforcement makes proactive threat defence practical even on standard consumer hardware.

---

## Objectives

- To capture live bidirectional network traffic across host and virtual network interfaces using **NFStream** and **Npcap** and map packet flows to the **NetFlow v3** feature schema.
- To train and serve a **Random Forest** multi-class classifier (Track A) capable of distinguishing Benign traffic from malicious categories (`Reconnaissance`, `DoS`, `Exploits`, `Fuzzers`, `Backdoor`, etc.).
- To design a **PyTorch GRU** time-series forecaster (Track B) operating on rolling 5-second traffic windows to predict cyberattack probability 30 seconds ahead with explainable risk drivers.
- To build a real-time **Spring Boot + React + MongoDB** security operations dashboard with WebSocket streaming, offline CSV batch analysis, historical audit reports, and JWT role-based access control.
- To integrate an active **OS-level Firewall Mitigation Module** (`netsh advfirewall` / `iptables`) and validate the complete pipeline end-to-end using controlled `nmap` and `hping3` simulations from **Ubuntu (WSL 2)**.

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
git clone https://github.com/AyushR64/netguard-app.git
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

Open **`http://localhost:5173`** in your browser and sign in with the default administrator credentials: **`admin`** / **`admin123`**.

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
│  • Hybrid live telemetry check (SYN ratio & port fanout)│
└───────────────────────────┬─────────────────────────────┘
                            │ REST Webhook
                            ▼
┌─────────────────────────────────────────────────────────┐       ┌──────────────────────────┐
│        Spring Boot Backend API (Java 21 :8080)          │◄─────►│   MongoDB (:27017)       │
│  • JWT Authentication & Role-Based Access Control       │       │   • Flow Alerts          │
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

1. **Live Packet Capture & Flow Extraction:** When monitoring starts on a chosen network interface, NFStream sniffs live packets via Npcap and aggregates bidirectional flows using a 5-second idle timeout. Each expired flow is converted into NetFlow v3 numerical features (protocol, source/destination ports, byte/packet counts, TCP flag bitmasks, flow duration, and inter-arrival timing).
2. **Dual-Track Machine Learning Inference:**
   - **Track A (Flow Detector):** Scales each flow with `flow_scaler.joblib` and runs `rf_detector.joblib` to classify the flow as `Benign` or a specific attack category (`Reconnaissance`, `DoS`, `Exploits`, etc.), calibrating half-open TCP SYN probes to minimize false positives on normal HTTPS browsing while reliably catching active port scans.
   - **Track B (30-Second Forecaster):** Aggregates live traffic into 5-second summary buckets (flow count, unique destination ports, SYN ratio, RST ratio, and malicious flow count) over a 12-bucket (60-second) rolling window. The PyTorch `AttackForecasterGRU` model combined with live behavioural telemetry computes the upcoming 30-second attack probability, risk tier (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), likely next category, and top risk drivers.
3. **Real-Time Alerting, Persistence & Mitigation:** FastAPI forwards detections and 5-second forecast updates to Spring Boot, which persists records into MongoDB and broadcasts them to connected React clients over WebSockets. Clicking **Block IP** triggers Spring Boot's firewall service to add a host-level `NetGuard_Block_<IP>` rule via `netsh advfirewall` (Windows) or `iptables` (Linux), immediately dropping subsequent traffic from the offending IPv4 address.

---

## Software Requirements Specification

### Overview of SRS

This Software Requirements Specification defines the functional capabilities, latency targets, and platform dependencies required to deploy and operate NetGuard IDS reliably across local development and lab environments.

### Functional Requirements

- Capture live network packets from user-selected host or virtual interfaces without requiring external hardware taps.
- Classify bidirectional network flows in real time into Benign or multi-class cyberattack categories with confidence scores.
- Compute and stream a rolling 30-second cyberattack probability forecast every 5 seconds with explainable risk drivers.
- Display real-time **Early Warning** alerts when forecasted attack probability crosses the `70%` (`HIGH`) and `90%` (`CRITICAL`) thresholds.
- Allow authenticated administrators to block and unblock offending IPv4 addresses at the OS firewall level and persist rule states in MongoDB.
- Support offline batch analysis of uploaded NetFlow v3 `.csv` files with category breakdowns and searchable historical reports.

### Non-Functional Requirements

- **Low Latency:** Update the rolling attack forecast window every **5 seconds** and stream live detections to the UI immediately upon flow expiration.
- **Resource Efficiency:** Operate smoothly alongside WSL 2 attack simulation on an **8 GB RAM** Windows laptop.
- **Security:** Protect backend management and firewall endpoints using stateless **JWT authentication** and role-based access control.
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
- **Application & Mitigation Layer (Spring Boot + MongoDB):** Handles JWT user authentication, REST API orchestration, WebSocket message brokering, MongoDB persistence for alerts/forecasts/blocklists, and native OS process execution for Windows Defender Firewall / `iptables` rules.
- **Intelligence & Capture Layer (FastAPI + NFStream + PyTorch + Scikit-learn):** Interfaces directly with host network adapters via Npcap/NFStream, extracts NetFlow v3 flow statistics, runs dual-track ML inference (Random Forest + GRU), and serves both real-time webhook events and batch CSV predictions.

### Data Flow / Activity Workflow

```text
[Select Adapter & Start Monitoring]
                │
                ▼
    [NFStream Sniffs Live Packets]
                │
                ▼
   [Extract Bidirectional Flow Features]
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
 [Click "Block IP" -> netsh / iptables OS Rule]
```

### Dataset Features Description

NetGuard IDS models are built around the **UQ NetFlow v3 (`NF-UNSW-NB15-v3`)** feature schema, enabling direct alignment between offline training CSVs and live NFStream flow extraction:

- **Flow Identifiers:** `IPV4_SRC_ADDR`, `IPV4_DST_ADDR`, `L4_SRC_PORT`, `L4_DST_PORT`, `PROTOCOL`
- **Volume & Byte Counters:** `IN_BYTES`, `OUT_BYTES`, `IN_PKTS`, `OUT_PKTS`, `SRC_TO_DST_SECOND_BYTES`, `DST_TO_SRC_SECOND_BYTES`
- **TCP Flags & State Telemetry:** `TCP_FLAGS`, `CLIENT_TCP_FLAGS`, `SERVER_TCP_FLAGS` (used to detect SYN floods, half-open port scans, and RST anomalies)
- **Timing & Duration Metrics:** `FLOW_DURATION_MILLISECONDS`, `DURATION_IN`, `DURATION_OUT`, inter-arrival timing statistics
- **Rolling Window Forecast Features (12×10 Tensor):** Per-5-second bucket aggregates including total flow count, unique destination ports, SYN flag ratio, RST flag ratio, byte/packet rates, and confirmed malicious flow count
- **Target Classes:** `Benign`, `Reconnaissance`, `DoS`, `Exploits`, `Fuzzers`, `Generic`, `Analysis`, `Backdoor`, `Shellcode`, `Worms`

---

## Implementation

### Project Directory Structure

```text
netguard-app/
├── ml-service/
│   ├── app/
│   │   ├── main.py              # FastAPI routes (/interfaces, /monitor/start, /monitor/stop, /predict)
│   │   ├── inference.py         # InferenceEngine (Random Forest + AttackForecasterGRU)
│   │   └── capture.py           # Live NFStream sniffer & 5-second rolling window aggregator
│   ├── artifacts/               # rf_detector.joblib, gru_forecaster.pt, scalers & metrics JSON
│   └── requirements.txt
├── backend-springboot/
│   ├── src/main/java/           # Controllers, Services, Repositories, JWT Security, WebSocket, Firewall
│   ├── src/main/resources/      # application.properties
│   └── pom.xml
└── frontend-react/
    ├── src/                     # Overview, LiveMonitor, CsvAnalyzer, Reports, Firewall, AccessControl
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

- **Live Packet Capture Module (`capture.py`):** Enumerates host network adapters via Npcap, launches a background `NFStreamer` capture thread when `/monitor/start` is called, maps live flow attributes to the NetFlow v3 feature vector, and feeds every completed flow into both Track A and the 5-second rolling window buffer.
- **Flow Detection Module (`inference.py` — Track A):** Standardizes live and CSV flow vectors using `flow_scaler.joblib` and runs multi-class probability inference with `rf_detector.joblib`. To prevent benign encrypted browsing from raising false alarms while preserving sensitivity to active TCP SYN scans (`nmap -sS` / `hping3 -S`), half-open SYN probes (`CLIENT_TCP_FLAGS` in `{2, 6}`) use combined non-benign probability (`1 - P(Benign)`).
- **30-Second Attack Forecasting Module (`inference.py` — Track B):** Maintains a `(12, 10)` rolling window of the last 60 seconds (twelve 5-second buckets). `AttackForecasterGRU` outputs an attack risk probability and predicted next attack category over the next 30 seconds, paired with live telemetry safeguards (`unique_ports`, `syn_ratio`, `flow_count`) and human-readable risk drivers.
- **OS Firewall Mitigation Module (Spring Boot):** Exposes authenticated REST endpoints to block or unblock IPv4 addresses. On Windows, it creates and deletes inbound Windows Defender Firewall rules named `NetGuard_Block_<IP>` via `netsh advfirewall firewall add/delete rule` and synchronizes every status change to MongoDB.

---

## Testing

### Test Plan and Test Cases

| Test ID | Scenario | Input / Action | Expected Result | Status |
| :--- | :--- | :--- | :--- | :---: |
| **TC-01** | Service & Adapter Discovery | Start FastAPI & IntelliJ IDEA (Spring Boot) as Admin; open `/live-monitor` | **WebSocket: Connected**; host adapters including `vEthernet (WSL)` appear in dropdown | Pass |
| **TC-02** | Normal Baseline Capture | Click **Start Monitoring** on idle adapter for 15s | Forecast chart stabilizes at `0% (LOW)` with driver `Normal traffic baseline` | Pass |
| **TC-03** | Live Port Scan Detection | Run `sudo nmap -sS -T4 --max-retries 1 -p 1-1500 <WIN_IP>` from WSL | WSL source IP flagged in red (`Reconnaissance` / `DoS`, 64–71% confidence) with **Block IP** button | Pass |
| **TC-04** | 30-Second Early Warning | Sustain port fan-out & 100% SYN ratio during `nmap` scan | Forecast spikes to `99.8% (CRITICAL)`; red **EARLY WARNING** banner lists port fan-out & SYN drivers | Pass |
| **TC-05** | OS Firewall Enforcement | Click **Block IP** on WSL attacker row; verify via `netsh` and `hping3 -c 5` | Rule `NetGuard_Block_<IP>` created in Windows Firewall; `hping3` reports **`100% packet loss`** | Pass |
| **TC-06** | Unblock & Recovery | Click **Unblock** on **Firewall** page; re-run `hping3 -c 3` | OS rule removed; `hping3` receives `flags=SA` replies (`0% packet loss`) | Pass |
| **TC-07** | Batch CSV Analysis | Upload NetFlow v3 `.csv` on **CSV Analyzer** | Returns total/attack/normal counts, average confidence, and category breakdown | Pass |

---

## Results & Discussion

### Model Evaluation Summary

> Populate the exact test metrics from your local `ml-service/artifacts/model_metrics.json` file below:

| Model Track | Architecture | Dataset Schema | Accuracy | Precision | Recall | F1-Score |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **Track A (Flow Detector)** | Random Forest (`rf_detector.joblib`) | UQ NetFlow v3 (`NF-UNSW-NB15-v3`) | *From `model_metrics.json`* | *From `model_metrics.json`* | *From `model_metrics.json`* | *From `model_metrics.json`* |
| **Track B (30s Forecaster)** | PyTorch GRU (`gru_forecaster.pt`) | Rolling 5s Buckets (`12×10`) | *From `model_metrics.json`* | *From `model_metrics.json`* | *From `model_metrics.json`* | *From `model_metrics.json`* |

### Live Detection & Firewall Verification

- **Pre-Block Verification:** Launching `sudo nmap -sS -T4 --max-retries 1 -p 1-1500 172.27.32.1` and `sudo hping3 -S -p 8080 -i u10000 -c 300 172.27.32.1` from Ubuntu WSL (`172.27.37.133`) produced 77–126 flows per 5-second bucket, 47–69 unique destination ports, and a `100.0%` SYN ratio. NetGuard IDS raised a **CRITICAL (`99.8%`) Early Warning** predicting `Reconnaissance` and streamed live detections to the dashboard.
- **Post-Block Verification:** Clicking **Block IP** registered `NetGuard_Block_172_27_37_133` in Windows Defender Firewall (`RemoteIP: 172.27.37.133/32`). Re-running `sudo hping3 -S -p 8080 -c 5 172.27.32.1` confirmed **`5 packets transmitted, 0 packets received, 100% packet loss`**.
- **Pre-Firewall Sniffing Behaviour:** Because Npcap captures packets at the low-level NIC driver layer *in front of* Windows Defender Firewall, NetGuard IDS continues logging incoming probes if a blocked attacker keeps scanning—consistent with standard IDS sensors (such as Snort and Suricata)—while the host firewall silently drops 100% of blocked traffic before it reaches any application port.

### Dashboard Screenshots

> Save your screenshots inside `docs/screenshots/` to display them on GitHub.

| Live Monitor & 30-Second Early Warning | Firewall & OS IP Blocklist |
| :---: | :---: |
| ![Live Monitor](docs/screenshots/live-monitor.png) | ![Firewall Page](docs/screenshots/firewall.png) |

---

## Conclusion

NetGuard IDS demonstrates an end-to-end, real-time cyber defence pipeline combining live NetFlow v3 packet capture (**NFStream**), flow-level multi-class threat classification (**Random Forest**), 30-second ahead temporal risk forecasting (**PyTorch GRU**), and active OS-level firewall enforcement (**Windows Defender Firewall / `iptables`**). Validated through controlled WSL 2 `nmap` and `hping3` simulations, the system accurately detects reconnaissance and SYN burst attacks, generates explainable early warnings over WebSockets, and enforces `100%` packet blocking against offending sources without disrupting legitimate host connectivity.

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
- **NetFlow v3:** A standardized flow feature schema (introduced by the University of Queensland) enabling consistent ML training across diverse NIDS datasets.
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
- *[Add Teammate Name](https://github.com/)*
- *[Add Teammate Name](https://github.com/)*

### License & Ethical Use Disclaimer

This project is released under the **MIT License**. All active network scanning and traffic-generation commands (`nmap`, `hping3`) documented here are strictly intended for authorized testing on your own local machine or isolated lab environments.

[Back to Top](#top)