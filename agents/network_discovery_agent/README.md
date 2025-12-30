# Network Discovery Agent (NDA)

**A modular, real-time IoT device intelligence agent.**

The **Network Discovery Agent (NDA)** is designed to identify and classify devices on a local network. Unlike standard scanners that only ping IP addresses, the NDA uses a dual-engine approach: **Active Scanning** to maintain a live inventory, and **Passive Traffic Analysis** to extract deep behavioral "fingerprints" from network packets using machine learning compatible feature vectors.

## 🚀 Key Features

*   **Real-time Active Discovery**:
    *   Uses **ARP Scanning** to discover live hosts in milliseconds.
    *   **OS Fingerprinting**: Uses **Nmap** to detect operating systems (e.g., "Windows 10", "Linux Kernel 5.x").
    *   **Hostname Resolution**: Uses **mDNS/DNS** to resolve local hostnames (e.g., "LivingRoom-TV.local").
    *   **Service Discovery**: Grabs **HTTP Banners** from port 80/8080.
    *   Resolves MAC addresses to Manufacturers (OUI Lookup).
    *   Maintains a stateful **Device Inventory** of all connected assets.
*   **Deep Passive Fingerprinting**:
    *   Analyzes traffic without connecting to the device (stealthy).
    *   Extracts **112 unique features** from every packet.
    *   **Confidence Scoring**: Provides a probability score (0.0 - 1.0) for every device classification.
*   **Enterprise Integration**:
    *   **SMA Alerting**: Automatically sends JSON alerts to a Security Management Agent (SMA) when new devices are found.
    *   **Scientific Foundation**: Feature extraction logic is ported directly from the research paper *"IoTDevID: A Behavior-Based Device Identification Method for the IoT" (IEEE 2022)*.
*   **Integrated ML Intelligence**:
    *   Includes a pre-trained **XGBoost Classifier** (`rf_model.pkl`) trained on the **IoTDevIDv2** dataset (60,000+ samples, 95% Accuracy).
    *   Classifies devices in real-time (e.g., "HueBridge", "D-LinkCam", "GoogleHome").

## 🛠 Architecture

The agent operates two parallel threads:

1.  **The Poller (Active Scanner)**:
    *   Wakes up every 30 seconds.
    *   Broadcasts ARP requests to the subnet.
    *   Updates the `INVENTORY` with new devices (IP, MAC, Vendor).
2.  **The Sniffer (Passive Receiver)**:
    *   Listens to the network interface in promiscuous mode.
    *   For every packet, it:
        1.  Identifies the source MAC.
        2.  Passes the packet to `PacketFeatureExtractor`.
        3.  Generates a **112-dimensional feature vector**.
        4.  Runs inference using the loaded ML Model.
        5.  Updates the device classification in the inventory.

## 📦 Installation

### Prerequisites
*   Linux (Recommended) or macOS.
*   Python 3.8+
*   Root/Administrator privileges (required for `scapy` packet capture).
*   **Nmap** (Required for OS fingerprinting):
    ```bash
    sudo apt install nmap
    ```

### Setup
1.  **Clone the repository**:
    ```bash
    git clone <repo_url>
    cd network_discovery_agent
    ```

2.  **Install dependencies**:
    ```bash
    pip install -r requirements.txt
    ```

## ⚡ Usage

To start the agent, run the main script with `sudo`:

```bash
sudo python3 agent.py
```
*The agent will load the model, discover devices, and print real-time classification results to the console.*

### Collecting New Training Data
To expand the dataset with your own devices (e.g., if you have a new smart plug):

1.  **Run the Capture Script**:
    ```bash
    sudo python3 capture_data.py "MySmartPlug" --count 1000
    ```
    *This captures 1,000 packets from the current network traffic and appends them to `training_data.csv` with the label `MySmartPlug`.*
    *(Tip: Ensure only the target device is active or filter traffic if possible, otherwise you might label your laptop's traffic as the smart plug!)*

2.  **Retrain the Model**:
    ```bash
    python3 train_model.py
    ```
    *The new label `MySmartPlug` will now be recognized by the agent.*

### Retraining the Model
The agent includes a pre-trained model (`rf_model.pkl`). To retrain it (e.g., if you have collected new data):  

1.  **Verify Data**: Ensure `training_data.csv` is present in this directory.
2.  **Run Training**:
    ```bash
    python3 train_model.py
    ```
    *This script performs automatic data cleaning (handling non-numeric values) and exports the new model artifacts.*

### Restoring Data from Original Repo
If `training_data.csv` is missing, you can recover it from the original `IoTDevIDv2` repository:

1.  Go to the `IoTDevIDv2` folder.
2.  Uncompress the archive:
    ```bash
    unrar x CSVs.rar
    ```
3.  Copy the training file to this agent's directory:
    ```bash
    cp "../IoTDevIDv2/CSVs/Aalto_train_IoTDevID.csv" ./training_data.csv
    ```
    *Note: The `train_model.py` script automatically cleans this raw file (e.g., fixing mixed-type columns) during the training process.*

### Configuration
By default, the agent attempts to guess your network interface. If it fails or lists 0 devices, manually set the interface in `agent.py`:

```python
# agent.py
if __name__ == "__main__":
    # Change 'None' to your specific interface, e.g., 'eth0', 'wlan0'
    agent = NetworkDiscoveryAgent(subnet="192.168.1.0/24", interface="wlan0")
    agent.start()
```

## 🔍 Technical Details

### Feature Vector Specification
The `PacketFeatureExtractor` converts raw packets into a numerical list suitable for ML models. Features include:

| Feature Group | Count | Examples |
| :--- | :--- | :--- |
| **IP/Ethernet** | ~20 | IPv4/v6, TTL, Header Length, Total Length |
| **TCP/UDP** | ~25 | Source/Dst Ports, Window Size, Sequence Numbers |
| **Flags** | ~15 | SYN, ACK, FIN, RST, DF (Don't Fragment) |
| **Protocols** | ~40 | DNS, DHCP, SSDP, HTTP, TLS, MQTT (mapped via ports/headers) |
| **Entropy** | 2 | Shannon Entropy (measure of encryption/compression), Payload Size |

**Total Dimensions**: 113 (Includes Protocol ID)

## ⚠️ Known Limitations
The current version has a few hardcoded configurations for demonstration purposes:
1.  **Vendor Database**: `scanner.py` uses a tiny hardcoded dictionary (Apple, Raspberry Pi, etc.). Most devices will show as "Unknown Vendor" until connected to a real OUI API.
2.  **Subnet**: Defaults to `192.168.1.0/24`. If your network is different (e.g., `10.0.0.x`), update the `agent = NetworkDiscoveryAgent(...)` line in `agent.py`.
3.  **Scan Interval**: The active scanner polls every 30 seconds.

## 🤝 Contributing

1.  **Add an ML Model**: You can swap the XGBoost for a Neural Network (CNN/LSTM) by updating `train_model.py`.
2.  **Enhance Scanner**: Add mDNS (`_services._dns-sd._udp.local`) discovery to find device names like `Chromecast-Ultra.local`.
