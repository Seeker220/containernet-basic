# Containernet IoT Network with Intelligent Router

This project simulates a home IoT network using [Containernet](https://containernet.github.io/).
It features an intelligent router with NAT, DNS services, traffic logging, and a **Dynamic Blacklist Manager**.

## Features

*   **Intelligent Router**: Acts as a gateway (`10.0.0.1`) providing NAT for internet access.
*   **IoT Devices**: Simulates "SmartTV", "Bulb", "Fridge", and "PC" as separate Docker containers.
*   **Dynamic DNS Proxy**: Intercepts DNS queries to block specific domains (returns `NXDOMAIN`).
*   **IP Blacklist Manager**: Blocks incoming/outgoing traffic for specific IPs.
*   **Stateful LAN Proxy ("Smart Switch")**:
    *   Intercepts traffic between devices on the same LAN (ARP/IP).
    *   Enforces isolation and blacklisting rules undetectable to the endpoints (Layer 2 Transparency).
    *   Enforces isolation and blacklisting rules undetectable to the endpoints (Layer 2 Transparency).
    *   Uses **Stateful Flow Caching** for performance (Packet 1: Check Rules -> Packet 2+: Fast Path).
*   **Port Security**: 
    *   Binds device MAC addresses to their physical switch ports. 
    *   **Drops** any traffic from a port if the Source MAC does not match the registered device (prevents spoofing).

# IoT Security Testbed: Use-Case "Undetectable LAN Isolation"

A high-fidelity stateful network simulation using **Containernet** (Docker + Mininet). This project demonstrates a **Transparent Layer 2 Proxy** capable of effectively isolating compromised IoT devices on a LAN without their knowledge, while providing a Stateful Firewall for WAN traffic.

## � Prerequisites
*   **OS**: Linux (Ubuntu 20.04+ recommended)
*   **Core**: [Docker Engine](https://docs.docker.com/engine/install/), [Python 3.8+](https://www.python.org/)
*   **Network**: [Open vSwitch](https://www.openvswitch.org/), `mininet`
*   **Python Libs**: `mininet`, `docker`, `scapy`, `requests` (Install via `sudo pip3 install -r requirements.txt` if available, or manually)
*   **Privileges**: Root access (`sudo`) is required for Mininet and OVS.

## �🚀 Quick Start


### 1. Start the Network
Run the setup script with `sudo` (required for Docker/Mininet).
```bash
sudo python3 network_setup.py
```
*   **Initial State**: The Router is online. All IoT devices (`SmartTV`, `Bulb`, etc.) are created but **disconnected** (cables unplugged).
*   **CLI**: You will be dropped into the `containernet>` CLI.

### 2. Connect a Device (Manual Onboarding)
Simulate connecting a device to the network (plugging in the cable).
```bash
containernet> py net.onboard_device('SmartTV')
```
*   **Verification**: The device will request an IP via DHCP (`10.0.0.x`) and verify router connectivity.
*   **Discovery**: You can scan the network using `router arp-scan --interface=router-eth0 --localnet`.


### 6. Dynamic Blacklist Manager 🛡️

The router includes a dynamic blacklist manager to block/unblock domains and IPs per device.

| Command | Description | Example |
| :--- | :--- | :--- |
| `py net.onboard_device('Device')` | Connect & register a device | `py net.onboard_device('SmartTV')` |
| `py net.block_domain(device, domain)` | Block a domain (DNS) | `py net.block_domain('SmartTV', 'netflix.com')` |
| `py net.unblock_domain(device, domain)` | Unblock a domain | `py net.unblock_domain('SmartTV', 'netflix.com')` |
| `py net.block_ip(device, ip)` | Block an IP address (WAN/LAN) | `py net.block_ip('SmartTV', '1.1.1.1')` |
| `py net.unblock_ip(device, ip)` | Unblock an IP address | `py net.unblock_ip('SmartTV', '1.1.1.1')` |
| `py net.show_blacklist()` | Show all active rules | `py net.show_blacklist()` |
| `py net.show_router_logs()` | Show unified security logs | `py net.show_router_logs()` |


**Behavior:**
*   **DNS Blocking**: Returns `NXDOMAIN` for blocked domains.
*   **WAN IP Blocking**: Uses `iptables` with State Tracking (Fast Path for established flows).
*   **LAN IP Blocking**: Uses `transparent_proxy.py` with Flow Caching. Blocks are undetectable (drop silently or Host Unreachable).

### 7. Logs & Debugging 📊
View logs directly from the CLI:
```bash
containernet> py net.show_router_logs()
```

**Log Tags to Look For:**
*   `[DNS-BLOCK]`: A domain query was blocked.
*   `[IP-BLOCK]`: A WAN packet was blocked by iptables.
*   `[FAST-PATH]`: Allowed WAN traffic bypassing Deep Packet Inspection (Performance).
*   `[LAN-BLOCK-TRY]`: A local LAN packet (ARP/IP) was intercepted and blocked.
*   `[Cached]`: A LAN packet hit the Flow Cache (Performance).

## Manual Interaction
You can open a shell inside any container:
```bash
# In a separate terminal
sudo docker exec -it mn.SmartTV /bin/bash
root@SmartTV:/# ping google.com
```

## 🧹 Cleanup & Reset
If you need to restart the network or if the script crashes, perform a full cleanup to avoid "Address already in use" errors.

1.  **Stop Mininet**:
    ```bash
    sudo mn -c
    ```
2.  **Remove Stale Docker Containers** (Essential if `mn -c` hangs):
    ```bash
    # Stop and remove all containers
    sudo docker stop $(sudo docker ps -aq)
    sudo docker rm $(sudo docker ps -aq)
    ```
3.  **Kill Stale Processes**:
    ```bash
    sudo pkill -f network_setup.py
    ```

## Troubleshooting & Verification
*   **Packet Logs**: `/var/log/blacklist_encounters.log` on the router shows all block events.
*   **Stealth Mode**: If you block `A -> B`, `A` cannot see `B` (ARP ignored). `B` can send to `A`, but `A` will drop the return path (ARP ignored), causing **Destination Host Unreachable**.
*   **Verification Commands**:
    *   **Ping**: `SmartTV ping -c 1 8.8.8.8` (WAN) or `10.0.0.160` (LAN).
    *   **DNS**: `SmartTV nslookup google.com`.
    *   **ARP**: `SmartTV arp-scan --localnet` (See who is visible).

## Network Layout
| Node | Role | IP | Details |
| :--- | :--- | :--- | :--- |
| **Router** | Gateway | `10.0.0.1` | DHCP Server, DNS Proxy, Firewall, LAN Proxy |
| **SmartTV** | IoT Device | DHCP | Samsung Smart TV |
| **Bulb** | IoT Device | DHCP | Smart Lightbulb |

## Future Roadmap 🚀
*   **Time-Based Rules**: Block Netflix only during study hours.
*   **Deep Packet Inspection (DPI)**: Analyze packet payloads for malicious patterns.
*   **Web Dashboard**: A GUI for managing the network and blacklist rules.

