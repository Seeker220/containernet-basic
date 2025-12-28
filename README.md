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
| **Full Logging** | All security events logged for analysis |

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
| `py net.onboard_device('Device')` | Connect device to network |
| `py net.block_ip(device, ip)` | Block IP for device |
| `py net.unblock_ip(device, ip)` | Unblock IP |
| `py net.block_domain(device, domain)` | Block domain (DNS) |
| `py net.unblock_domain(device, domain)` | Unblock domain |
| `py net.show_blacklist()` | Show all rules |
| `py net.show_router_logs()` | Show security logs |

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
