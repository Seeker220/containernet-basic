# Traffic Monitoring & Profiling Agent (TMPA)

## Overview
The **Traffic Monitoring & Profiling Agent (TMPA)** is an advanced, lightweight system designed to detect anomalies in IoT network traffic. By leveraging deep learning (Autoencoders) and statistical feature extraction (N-BaIoT), it establishes a robust baseline of "normal" device behavior and flags deviations in real-time.

This agent is particularly effective against botnets (like Mirai/Gafgyt) which exhibit distinct traffic patterns compared to normal IoT idle/active states.

## Design Origins

This agent synthesizes concepts from several open-source IoT security projects:

- **[N-BaIoT-reloaded](https://github.com/husseinalygit/N-BaIoT-reloaded)**: Provided the core **Anomaly Detection Algorithm**.
    - *Adopted*: Damped Window statistical feature extraction (5 time windows) and the Deep Autoencoder architecture.
- **[IoTShark](https://github.com/sahilmgandhi/IotShark)**: Inspired the **Traffic Capture Infrastructure**.
    - *Adopted*: `scapy`-based packet sniffing pipeline and device-specific filtering logic.
- **[Sniffnet](https://github.com/GyulyVGC/sniffnet) / IoT-23**: Influenced the **Flow Profiling & Alerting**.
    - *Adopted*: 5-tuple flow aggregation and the alert management structure.


## Table of Contents
- [Theory of Operation](#theory-of-operation)
- [Project Structure](#project-structure)
- [Installation](#installation)
- [Usage Guide](#usage-guide)
    - [1. Data Collection & Training](#1-data-collection--training)
    - [2. Real-time Monitoring](#2-real-time-monitoring)
- [Configuration & Tuning](#configuration--tuning)
- [Troubleshooting](#troubleshooting)

## Theory of Operation

The agent operates on the principle of **Unsupervised Anomaly Detection**.

1.  **Damped Window Statistics (Feature Extraction)**:
    - Instead of analyzing raw packets, we extract statistical features (Mean, Variance, Correlation) over time.
    - We use a **decay factor** (damped window) to give more weight to recent packets while retaining historical context.
    - **Features**:
        - **Packet Size**: Indicates data volume shifts (e.g., exfiltration).
        - **Jitter (Inter-arrival time)**: Indicates timing pattern shifts (e.g., DoS attack vs video stream).
    - **Windows**: We calculate these over multiple timescales (100ms, 500ms, 1.5s, 10s, 1min) to capture both bursty and long-term anomalies.

2.  **Deep Autoencoder (The Brain)**:
    - An Autoencoder is a neural network trained to *compress* (encode) and then *reconstruct* (decode) its input.
    - **Training**: We train it ONLY on "normal" traffic. It learns to reconstruct normal patterns perfectly (Low Error).
    - **Anomaly Detection**: When "abnormal" traffic (attack) occurs, the model fails to reconstruct it accurately because it has never seen such patterns.
    - **Metric**: We use **Mean Squared Error (MSE)** between the Input and the Reconstruction.
        - `MSE < Threshold` = Normal
        - `MSE > Threshold` = Anomaly

## Project Structure

```
traffic_monitoring_agent/
├── __init__.py
├── main_agent.py          # Entry point. Orchestrates Capture -> FE -> Model.
├── packet_capture.py      # Scapy-based sniffer. Pushes packets to queue.
├── feature_extractor.py   # Implements N-BaIoT statistical features (25 dims).
├── model.py               # PyTorch Autoencoder definition (Encoder/Decoder).
├── anomaly_detector.py    # Class to load model, scale data, and predict.
├── utils.py               # Helpers: Logging, StreamScaler (MinMax).
└── requirements.txt       # Dependencies.
```

## Installation

### Prerequisites
- **OS**: Linux (recommended for `scapy` performance).
- **Python**: 3.8 or higher.
- **Privileges**: Root/Sudo access is **mandatory** to capture network packets.

### Setup
1.  Clone the repository.
2.  Install dependencies:
    ```bash
    pip install -r traffic_monitoring_agent/requirements.txt
    ```

## Usage Guide

The agent is run via the `main_agent.py` module. 

**Important**: Always run from the parent directory of `traffic_monitoring_agent` to ensure python imports work correctly.

### 1. Data Collection & Training
Before the agent can detect anomalies, it must learn what "normal" looks like for your specific device.

1.  **Identify your Target**: Find the IP address of the IoT device (e.g., `192.168.1.50`) and your network interface (e.g., `wlan0`, `eth0`).
2.  **Run Training Mode**:
    ```bash
    sudo python3 -m traffic_monitoring_agent.main_agent train \
        --interface wlan0 \
        --target-ip 192.168.1.50 \
        --train-samples 5000 \
        --epochs 50 \
        --model-dir models/my_device_v1
    ```
    - **Process**: The agent will listen for 5000 packets. *Make sure to generate normal activity on the device during this time (e.g., toggle lights, stream video)*.
    - **Result**: A trained model (`model.pth`) and scaler (`scaler.json`) will be saved in `models/my_device_v1`.

### 2. Real-time Monitoring
Now, use the trained model to monitor traffic.

```bash
sudo python3 -m traffic_monitoring_agent.main_agent monitor \
    --interface wlan0 \
    --target-ip 192.168.1.50 \
    --model-dir models/my_device_v1 \
    --threshold 0.05 \
    --verbose
```

- **Output Explanation**:
    - `Normal. Score: 0.0023`: The traffic matches the baseline well.
    - `ANOMALY DETECTED! Score: 0.4512`: The traffic is significantly different from the baseline (Score > Threshold).

## Configuration & Tuning

### Adjusting Sensitivity (Threshold)
The most common tuning parameter is the `--threshold`.
- **Too High (e.g., 0.5)**: You might miss subtle attacks (False Negatives).
- **Too Low (e.g., 0.001)**: You will get constant alerts for minor normal variations (False Positives).
- **Tip**: Run in `--verbose` mode during normal operation. Note the typical "Score" values (e.g., average 0.005, max 0.02). Set your threshold slightly above the max (e.g., 0.05).

### Defining "Normal"
Your model is only as good as your training data.
- If you train while the device is *idle*, the model will flag *active* usage as an anomaly.
- **Best Practice**: Ensure your training phase includes all typical states of the device (Idle, Booting, Active usage).

## Troubleshooting

### `Permission denied` / `Operation not permitted`
**Cause**: You are trying to capture packets without root privileges.
**Fix**: Use `sudo`.

### `OSError: [Errno 19] No such device`
**Cause**: The interface name (`--interface`) is incorrect.
**Fix**: Run `ip addr` or `ifconfig` to find the correct name (e.g., `wlp3s0`, `enp0s3`).

### High Latency / Dropped Packets
**Cause**: Scapy is python-based and not optimized for Gigabit line speeds.
**Fix**: This agent is designed for **IoT** traffic (usually low bandwidth). For high-speed links, consider using `AF_PACKET` sockets or specialized drivers, though that requires code modification in `packet_capture.py`.

## Enhanced Features (Implemented)

The agent now includes the following advanced capabilities:

1.  **DNS & TLS Feature Extraction**:
    - Extracted statistical patterns from DNS queries (length) and TLS handshakes (frequency) to detect tunneling or command & control traffic.
    
2.  **Flow-Level Aggregation (5-tuple)**:
    - Traffic is now aggregated and analyzed per 5-tuple flow (`SrcIP`, `DstIP`, `SrcPort`, `DstPort`, `Proto`) for granular profiling.
    
3.  **Alert Reporting**:
    - Alerts are logged to `alerts.json` and the console in real-time. This file can be ingested by SIEM tools.

## Compliance Matrix (Implementation vs Requirements)

| Requirement Category | Requirement Item | Implementation Status | Notes |
| :--- | :--- | :--- | :--- |
| **Responsibilities** | Capture & Aggregate Flows (5-tuple) | ✅ Implemented | Using `FlowFeatureExtractor` in `feature_extractor.py`. |
| | Extract Statistical Features | ✅ Implemented | Packet counts, bytes, inter-arrival times. |
| | **DNS/TLS Patterns** | ✅ Implemented | Simplified heuristic (Query Length, ClientHello Count). |
| | Build per-device baselines | ✅ Implemented | Autoencoder trained per Target IP. |
| | Detect anomalies in real-time | ✅ Implemented | `monitor_mode` in `main_agent.py`. |
| **ML Models** | **Deep Autoencoder** | ✅ Implemented | 5-layer PyTorch Autoencoder. |
| | LSTM / GRU | ❌ Not Implemented | Autoencoder chosen as primary model. |
| | Isolation Forest / One-Class SVM | ❌ Not Implemented | Can be swapped in `anomaly_detector.py`. |
| | GMM | ❌ Not Implemented | |
| **Inputs** | Continuous Flow Data | ✅ Implemented | Scapy Sniffer. |
| | Device Type from NDA | ⚠️ Manual | Passed via `--target-ip` CLI arg. |
| **Outputs** | Per-device Anomaly Score (0-1) | ✅ Implemented | MSE Score (unbounded, but effectively 0-1 scaled). |
| | Anomaly Descriptions | ⚠️ Partial | Binary "High MSE" alert. |
| | **Alerts to IDA/IRA** | ⚠️ Simulated | Logs to `alerts.json` (mock integration). |
| **Tools/Libraries** | Flow Collection (`scapy`) | ✅ Implemented | `packet_capture.py` uses Scapy. |
| | Feature Extraction (`netaddr`/custom) | ✅ Implemented | Custom Python pipeline in `feature_extractor.py`. |
| | ML (`PyTorch`/`sklearn`) | ✅ Implemented | `PyTorch` used for Autoencoder. |


## Roadmap (Future)

1.  **Rich Anomaly Descriptions**:
    - Classify anomalies (e.g., "Port Scan", "Data Exfiltration") using a secondary supervised classifier.

2.  **Upstream Integration (Webhooks)**:
    - Add native support for Slack/PagerDuty webhooks in `alert_manager.py`.

