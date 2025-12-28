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

## License

MIT
