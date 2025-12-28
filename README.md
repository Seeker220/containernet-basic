# Containernet IoT Network with Intelligent Router

This project simulates a home IoT network using [Containernet](https://containernet.github.io/).
It features an intelligent router with NAT, DNS services, traffic logging, and a **Dynamic Blacklist Manager**.

## Features

*   **Intelligent Router**: Acts as a gateway (`10.0.0.1`) providing NAT for internet access.
*   **IoT Devices**: Simulates "SmartTV", "Bulb", "Fridge", and "PC" as separate Docker containers.
*   **Dynamic DNS Proxy**: Intercepts DNS queries to block specific domains (returns `NXDOMAIN`).
*   **IP Blacklist Manager**: Blocks incoming/outgoing traffic for specific IPs.
*   **Traffic Logging**: Logs full flow metadata (IP/TCP/UDP/ICMP) and blacklist encounters.
*   **Custom MAC Addresses**: Simulates real vendor OUIs (e.g., Samsung for TV, Espressif for Bulb).
*   **CLI Management**: Dynamic command-line interface to block/unblock resources at runtime.

## Quick Start

### 1. Requirements
*   Ubuntu 20.04+ (or compatible Linux)
*   Docker
*   Open vSwitch
*   Python 3

### 2. Installation
Run the install script to set up dependencies and building the project:
```bash
./util/install.sh
```

### 3. Running the Network
Start the network simulation:
```bash
sudo python3 network_setup.py
```
*Note: Run with `sudo` as Mininet requires root privileges.*

## Usage

### 4. CLI Commands
Once the CLI starts (`containernet>`), you can key in commands:

| Command | Description |
| :--- | :--- |
| `nodes` | List all running nodes |
| `py net.onboard_device('DeviceName')` | Connect a device (e.g., `SmartTV`) to the network |
| `device ping target` | Ping from a device (e.g., `SmartTV ping google.com`) |
| `exit` | Stop the network and clean up |

### 5. Onboarding Devices
Devices start disconnected. Connect them manually:
```bash
containernet> py net.onboard_device('SmartTV')
containernet> py net.onboard_device('Bulb')
```
*   **Verification**: The device will request an IP via DHCP (`10.0.0.x`) and verify router connectivity.
*   **Discovery**: You can scan the network using `router arp-scan --interface=router-eth0 --localnet`.

### 6. Dynamic Blacklist Manager 🛡️

The router includes a dynamic blacklist manager to block/unblock domains and IPs per device.

| Command | Description | Example |
| :--- | :--- | :--- |
| `py net.block_domain(device, domain)` | Block a domain (DNS) | `py net.block_domain('SmartTV', 'netflix.com')` |
| `py net.unblock_domain(device, domain)` | Unblock a domain | `py net.unblock_domain('SmartTV', 'netflix.com')` |
| `py net.block_ip(device, ip)` | Block an IP address | `py net.block_ip('SmartTV', '1.1.1.1')` |
| `py net.unblock_ip(device, ip)` | Unblock an IP address | `py net.unblock_ip('SmartTV', '1.1.1.1')` |
| `py net.show_router_logs()` | Show all logs | `py net.show_router_logs()` |

**Behavior:**
*   **DNS Blocking**: Returns `NXDOMAIN` for blocked domains.
*   **IP Blocking**: Drops packets at the router level (updates every 30s).
*   **Logging**: Attempts are logged in the router logs.

### 7. Logs & Debugging
View logs directly from the CLI:
```bash
containernet> py net.show_router_logs()
```
This shows DHCP, ARP, Traffic Metadata, and Blacklist Encounters (DNS & IP).

## Manual Interaction
You can open a shell inside any container:
```bash
# In a separate terminal
sudo docker exec -it mn.SmartTV /bin/bash
root@SmartTV:/# ping google.com
```

## Troubleshooting
*   **Network Conflicts**: If the script fails, run `sudo mn -c` to clean up.
*   **DNS Issues**: If devices bypass the proxy, the onboarding script forces `/etc/resolv.conf` to `10.0.0.1`.
*   **IP Blocking Delay**: IP blocks might take up to 30 seconds to apply (polling interval).

## Network Layout
| Node | Role | IP | Details |
| :--- | :--- | :--- | :--- |
| **Router** | Gateway | `10.0.0.1` | DHCP Server, DNS Proxy, Firewall |
| **SmartTV** | IoT Device | DHCP | Samsung Smart TV |
| **Bulb** | IoT Device | DHCP | Smart Lightbulb |

## Web Dashboard 🎨

The router now includes a **modern web-based control panel** with a sleek, colorful UI featuring:

*   **Real-time Device Monitoring**: View all connected devices, their status, IP, and MAC addresses
*   **Dynamic Blacklist Management**: Block/unblock domains and IPs through an intuitive interface
*   **Live System Logs**: Monitor traffic, DNS queries, and blacklist encounters in real-time
*   **Statistics Dashboard**: Visual stats showing total devices, online devices, and blocked items
*   **Responsive Design**: Gradient-based modern UI with smooth animations

### Accessing the Dashboard

Once the network is running, access the dashboard at:
```
http://10.0.0.1:8080
```

The dashboard is automatically started when the router container initializes. You can access it from:
- Your host machine's browser (if proper routing is configured)
- From any connected IoT device in the network

### Dashboard Features

1. **Device Overview**: See all devices with online/offline status
2. **Control Center**: 
   - Select a device
   - Choose to block domains or IP addresses
   - Add or remove blocking rules instantly
3. **System Logs**: View real-time logs categorized by type (Traffic, DNS, Blacklist)
4. **Auto-refresh**: Dashboard updates every 5 seconds automatically

## Enhanced Terminal Control 💻

The CLI now features improved formatting with:
- Color-coded section headers
- Emoji icons for better visual organization
- Quick reference to all available commands
- Web dashboard URL prominently displayed

## Future Roadmap 🚀
*   **Intercept Local Traffic**: Currently, devices on the same LAN can communicate directly via the switch, bypassing the router. Future updates will implement **Client Isolation** using OpenFlow rules on the switch or Private VLANs to force all traffic through the router for inspection.
*   **Deep Packet Inspection (DPI)**: Analyze packet payloads for malicious patterns.
*   ~~**Web Dashboard**: A GUI for managing the network and blacklist rules.~~ ✅ **COMPLETED**

