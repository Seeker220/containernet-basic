# Containernet IoT Security Testbed

A high-fidelity network simulation using **Containernet** (Docker + Mininet) that demonstrates a **Stealth IoT Security Gateway** with transparent LAN interception and per-device blacklisting.

## Features

| Feature | Description |
|---------|-------------|
| **Stealth ARP** | Intercepts traffic while showing real device MACs to `arp-scan` |
| **LAN Isolation** | Block device-to-device communication invisibly |
| **Per-Device Blacklist** | Block specific IPs/domains for individual devices |
| **Port Security** | MAC binding prevents spoofing attacks |
| **DNS Filtering** | Block domains via NXDOMAIN response |
| **Full PCAP Capture** | Record all traffic to PCAP files for Wireshark analysis |
| **Full Logging** | All security events logged for analysis |
| **Network Discovery** | Real-time device identification and classification (NDA) |
| **Traffic Profiling** | ML-based anomaly detection for IoT streams (TMPA) |
| **Vuln Scanning** | On-demand port and service scanning (VMA) |
| **Risk Scoring** | Dynamic risk assessment based on vulnerabilities and traffic (DRSPA) |

## Prerequisites

- **OS**: Linux (Ubuntu 20.04+ recommended)
- **Core**: [Docker Engine](https://docs.docker.com/engine/install/), Python 3.8+
- **Network**: [Open vSwitch](https://www.openvswitch.org/), Mininet, Containernet
- **Privileges**: Root access (`sudo`)

## Quick Start

### 1. Start the Network
```bash
sudo python3 network_setup.py
```

### 2. Onboard Devices
```bash
containernet> py net.onboard_device('SmartTV')
containernet> py net.onboard_device('PC')
```

### 3. Test Connectivity
```bash
containernet> PC ping -c 3 8.8.8.8           # WAN
containernet> PC ping -c 3 10.0.0.187        # LAN
containernet> PC arp-scan --interface=eth1 --localnet
```

### 4. Block Devices
```bash
# Block PC from SmartTV's view
containernet> py net.block_ip('SmartTV', '10.0.0.160')

# Now SmartTV's arp-scan won't show PC
containernet> SmartTV arp-scan --interface=eth1 --localnet
```

## Commands Reference

| Command | Description |
|---------|-------------|
| **Core Network** | |
| `py net.onboard_device('Device')` | Connect device to network |
| `py net.block_ip(device, ip)` | Block IP for device |
| `py net.unblock_ip(device, ip)` | Unblock IP |
| `py net.block_domain(device, domain)` | Block domain (DNS) |
| `py net.unblock_domain(device, domain)` | Unblock domain |
| `py net.show_router_logs()` | Show security logs |
| **Agents** | |
| `py net.nda_start()` / `stop()` | Control Discovery Agent |
| `py net.nda_dashboard()` | View Discovered Devices |
| `py net.tmpa_monitor(ip)` | Start Traffic Anomaly Monitor |
| `py net.scan_device(dev)` | Run Vulnerability Scan |
| `py net.drspa_risk(dev)` | Show Device Risk Score |
| `py net.full_security_scan(dev)` | Full Audit (Scan + Risk) |

## Security Agents

The testbed integrates four advanced security agents for comprehensive IoT protection:

### 1. Network Discovery Agent (NDA)
*Real-time device inventory and classification.*
- **Purpose**: Automatically discovers devices, identifies OS/Vendor, and maintains live inventory.
- **Commands**:
    - `net.nda_start()`: Start background discovery.
    - `net.nda_dashboard()`: View discovered devices JSON.
    - `net.nda_stop()`: Stop agent.

### 2. Traffic Monitoring & Profiling Agent (TMPA)
*Deep Learning-based Anomaly Detection.*
- **Purpose**: Learns normal traffic patterns (training) and detects anomalies (monitoring) using Autoencoders.
- **Commands**:
    - `net.tmpa_capture(target_ip)`: Start training mode (data collection).
    - `net.tmpa_monitor(target_ip)`: Start real-time monitoring.
    - `net.tmpa_stop()`: Stop all TMPA processes.

### 3. Vulnerability Management Agent (VMA)
*On-demand Vulnerability Scanning.*
- **Purpose**: Scans devices for open ports and vulnerable services.
- **Commands**:
    - `net.scan_device('SmartTV')`: Basic scan.
    - `net.scan_device('SmartTV', aggressive=True)`: Deep scan (OS/Service detection).
    - `net.scan_ip('10.0.0.50')`: Scan arbitrary IP.

### 4. Device Risk Scoring & Protection Agent (DRSPA)
*Holistic Risk Assessment.*
- **Purpose**: Aggregates data from VMA, TMPA, and traffic logs to calculate a risk score (0-100).
- **Commands**:
    - `net.drspa_dashboard()`: View global risk dashboard.
    - `net.drspa_risk('SmartTV')`: View specific device risk score.
    - `net.full_security_scan('Device')`: Run VMA scan + Import to DRSPA + Calculate Risk.

## PCAP Traffic Capture

Full packet capture of all traffic through the router for analysis with Wireshark or tcpdump.

### PCAP Commands

| Command | Description |
|---------|-------------|
| `py net.show_pcap_stats()` | Show capture status and statistics |
| `py net.list_pcap_files()` | List all captured PCAP files |
| `py net.stop_pcap_capture()` | Stop packet capture |
| `py net.start_pcap_capture()` | Start packet capture |
| `py net.start_pcap_capture('tcp port 80')` | Start with BPF filter |
| `py net.merge_pcap_files()` | Merge all PCAP files into one |
| `py net.export_pcap('/tmp/pcaps')` | Export files to host filesystem |

### Usage Example

```bash
# PCAP capture starts automatically with the network
# Check capture status
containernet> py net.show_pcap_stats()

# Stop capture and list files
containernet> py net.stop_pcap_capture()

# Export to host for Wireshark analysis
containernet> py net.export_pcap('/tmp/pcap_export')

# Start with custom filter (e.g., only HTTP traffic)
containernet> py net.start_pcap_capture('tcp port 80 or tcp port 443')
```

### BPF Filter Examples

| Filter | Description |
|--------|-------------|
| `tcp` | All TCP traffic |
| `udp` | All UDP traffic |
| `tcp port 80` | HTTP traffic |
| `tcp port 443` | HTTPS traffic |
| `host 10.0.0.10` | Traffic to/from specific IP |
| `src host 10.0.0.10` | Traffic from specific IP |
| `net 10.0.0.0/24` | Traffic within subnet |
| `icmp` | ICMP/ping traffic |
| `arp` | ARP packets only |

### PCAP File Location

- **Inside router container**: `/var/log/pcap/`
- **Exported to host**: Specified path (default: `/tmp/pcap_export`)

Files are automatically rotated at 100MB or 100,000 packets.

## How Blocking Works

When you run `net.block_ip('SmartTV', '10.0.0.160')`:

1. **SmartTV cannot see PC** - ARP requests for PC are silently dropped
2. **SmartTV cannot ping PC** - Would fail at ARP resolution
3. **PC can still see SmartTV** - PC's ARP requests work normally
4. **PC cannot communicate** - SmartTV can't reply (no ARP for PC)

For full bidirectional blocking, add both rules:
```python
net.block_ip('SmartTV', '10.0.0.160')  # SmartTV blocks PC
net.block_ip('PC', '10.0.0.187')       # PC blocks SmartTV
```

## Network Layout

| Node | Role | IP | Details |
|------|------|-----|---------|
| **Router** | Gateway | `10.0.0.1` | DHCP, DNS, NAT, LAN Proxy |
| **NAT** | Bridge | `10.0.0.254` | WAN access |
| **SmartTV** | IoT | DHCP | Apple MAC prefix |
| **Bulb** | IoT | DHCP | Smart lightbulb |
| **Fridge** | IoT | DHCP | Smart appliance |
| **PC** | Client | DHCP | User device |

## Logs

- `/var/log/blacklist_encounters.log` - Block events
- `/var/log/transparent_proxy.log` - Proxy debug
- `/var/log/dnsmasq.log` - DNS queries

## Cleanup

```bash
# One-liner for clean rebuild
sudo pkill -9 -f network_setup.py; sudo docker rm -f mn.router mn.SmartTV mn.Bulb mn.Fridge mn.PC 2>/dev/null; sudo mn -c; sudo ip link delete nat0-eth0 2>/dev/null; echo "Cleanup complete"
```

Or step-by-step:
```bash
containernet> exit      # Exit CLI
sudo mn -c              # Cleanup Mininet
sudo docker rm -f $(docker ps -aq)  # Remove containers
```

## Documentation

- [IMPLEMENTATION.md](IMPLEMENTATION.md) - Technical implementation details
- [QUICKSTART.md](QUICKSTART.md) - Quick start guide
- [todo.md](todo.md) - Original requirements

## Roadmap

### 1. Device Lifecycle
- [ ] Handle device disconnect/reconnect gracefully
- [ ] Persist device state across network restarts

### 2. Security Hardening

**IP Spoofing Protection:**
> Current: PC (valid MAC) can claim SmartTV's IP (10.0.0.10). Blacklist checks PC's MAC → PC's rules apply.
> 
> Fix: Add IP-to-MAC binding in OVS (not just MAC-to-port).

```bash
# Proposed: For each device, add explicit IP binding
# (Device on port 3 with MAC X must use IP Y)
ovs-ofctl add-flow s1 priority=2500,ip,in_port=3,dl_src=PC_MAC,nw_src=PC_IP,actions=NORMAL
ovs-ofctl add-flow s1 priority=2400,ip,in_port=3,actions=DROP  # Reject spoofed IPs
```

- [ ] Implement IP-MAC binding enforcement
- [ ] Certificate validation for LAN domain communication (mitigate fake CA/DNS spoofing)
- [ ] Implement Whitelist and Templist
- [ ] Implement WAN -> LAN blocking
### 3. Performance Optimization

| Current | Improvement | Impact |
|---------|-------------|--------|
| Python/Scapy proxy | eBPF/XDP filtering | 10-100x faster |
| Per-packet Python callback | OVS conntrack + ct_state | Wire-speed stateful |
| FLOW_CACHE in Python dict | OVS `learn` action | Hardware-accelerated |
| Python ARP handler | OVS ARP responder | Reduces CPU load |
| Single-threaded proxy | Multi-queue RX + threading | Better CPU utilization |

### 4. Future Features
- [ ] Time-based rules (e.g., block Netflix during study hours)
- [ ] Deep Packet Inspection (DPI) for malicious patterns
- [ ] Web dashboard for rule management
- [ ] Traffic analytics and visualization

## License

MIT
