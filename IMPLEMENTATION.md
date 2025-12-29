# Implementation Details

## Overview

This project implements a **Stealth IoT Security Gateway** using Containernet. The router provides transparent LAN interception, per-device blacklisting, and full internet connectivity - all undetectable to the devices on the network.

## Architecture

```
                    Internet (Host WAN)
                           │
                           │ NAT
                           │
    [NAT Bridge] ─────── [Switch s1] ────── [Controller c0]
     10.0.0.254             │
                            │
                      ┌─────┴─────┐
                      │  Router   │
                      │ 10.0.0.1  │
                      │           │
                      │ Services: │
                      │ • NAT     │
                      │ • DNS     │
                      │ • DHCP    │
                      │ • Proxy   │
                      └─────┬─────┘
                            │
        ┌───────────────────┼───────────────────┬────────────┐
        │                   │                   │            │
    [SmartTV]           [Bulb]             [Fridge]       [PC]
   DHCP Assigned      DHCP Assigned       DHCP Assigned  DHCP Assigned
```

## Key Features

### 1. Stealth ARP (Virtual ARP)

The router intercepts ARP requests and replies with **real device MACs** (from dnsmasq.leases), making the network appear normal to tools like `arp-scan`.

**How it works:**
1. Device sends ARP broadcast: "Who has 10.0.0.x?"
2. Proxy intercepts the broadcast (via OVS)
3. Proxy looks up real MAC from `/var/lib/misc/dnsmasq.leases`
4. Proxy replies with the **real** device MAC
5. OVS rewrites dst_MAC to Router MAC for interception

**Result:** `arp-scan` shows real vendor MACs, but traffic still goes through router.

### 2. LAN Interception (OVS + mod_dl_dst)

All device traffic is redirected to the router using OpenFlow rules:

```bash
# Device → Router (with MAC rewrite)
priority=2000,in_port={port},dl_src={mac},actions=mod_dl_dst:{router_mac},output:1

# Router → Device (explicit egress)
priority=1500,in_port=1,dl_dst={mac},actions=output:{port}

# Fallback (for router-originated traffic)
priority=100,in_port=1,actions=NORMAL
```

The `mod_dl_dst` action rewrites the destination MAC to the router's MAC, ensuring the kernel processes it for the transparent proxy to intercept.

### 3. Transparent Proxy

The proxy (`transparent_proxy.py`) runs on the router and handles:

| Traffic Type | Action |
|--------------|--------|
| **ARP Requests** | Synthetic reply with real MAC (or DROP if blocked) |
| **LAN → WAN** | Let kernel handle NAT |
| **WAN → LAN** | Kernel forwards (OVS delivers) |
| **LAN → LAN** | Proxy forwards (kernel blocked by iptables) |

### 4. Per-Device Blacklisting

Block specific IPs for individual devices:

```python
# Block PC from SmartTV's view
net.block_ip('SmartTV', '10.0.0.160')

# Result:
# - SmartTV's arp-scan won't show PC
# - SmartTV can't ping PC (can't ARP for it)
# - PC can still see SmartTV in ARP
# - PC's traffic to SmartTV is forwarded, but SmartTV can't reply
```

**Blocking Logic:**
1. **ARP Blocking**: Proxy ignores ARP requests from device to blocked IP
2. **IP Blocking**: Proxy drops IP packets from device to blocked IP
3. **Logging**: All block events logged to `/var/log/blacklist_encounters.log`

### 5. Port Security

Each device's MAC is bound to its switch port:

```bash
# Only allow registered MAC from this port
priority=2000,in_port={port},dl_src={mac},actions=...

# Drop all other traffic from this port
priority=500,in_port={port},actions=DROP
```

## Implementation Details

### OVS Flow Rules

| Priority | Match | Action | Purpose |
|----------|-------|--------|---------|
| 2000 | `in_port=X,dl_src=MAC` | `mod_dl_dst:ROUTER,output:1` | Device→Router with MAC rewrite |
| 1500 | `in_port=1,dl_dst=MAC` | `output:X` | Router→Device (explicit) |
| 1500 | `in_port=1,dl_dst=NAT_MAC` | `output:2` | Router→NAT |
| 500 | `in_port=X` | `DROP` | Port security (deny spoofing) |
| 100 | `in_port=1` | `NORMAL` | Router→Any (fallback) |

### iptables Rules (setup_nat.sh)

```bash
# Enable IP forwarding
sysctl -w net.ipv4.ip_forward=1

# NAT for WAN access
iptables -t nat -A POSTROUTING -o router-eth0 -j MASQUERADE

# Block ICMP redirects (confusing in this topology)
iptables -A OUTPUT -p icmp --icmp-type redirect -j DROP

# Allow traffic to NAT gateway (must be before LAN DROP)
iptables -A FORWARD -i router-eth0 -o router-eth0 -d 10.0.0.254 -j ACCEPT

# Block kernel LAN→LAN forwarding (proxy handles it)
iptables -A FORWARD -i router-eth0 -o router-eth0 -s 10.0.0.0/24 -d 10.0.0.0/24 -j DROP
```

### Transparent Proxy Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                     transparent_proxy.py                         │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  1. Packet arrives (BPF filter: dst=ROUTER_MAC or broadcast)    │
│                              │                                   │
│                              ▼                                   │
│  2. Is it ARP?  ──Yes──→  Check blacklist for (src_mac, target) │
│        │                       │                                 │
│        │               Blocked? → Log & DROP                     │
│        │                       │                                 │
│        │               Allowed? → Synthetic reply (real MAC)     │
│        │                                                         │
│        No                                                        │
│        │                                                         │
│        ▼                                                         │
│  3. Is it IP?                                                    │
│        │                                                         │
│        ├── LAN→WAN? → Return (kernel NAT)                        │
│        │                                                         │
│        ├── WAN→LAN? → Return (kernel forwards)                   │
│        │                                                         │
│        └── LAN→LAN? → Check blacklist                            │
│                            │                                     │
│                    Blocked? → Log & DROP                         │
│                            │                                     │
│                    Allowed? → Rewrite dst_MAC → Forward          │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

## File Structure

```
containernet-basic/
├── network_setup.py              # Main Containernet script
├── Dockerfile.router             # Router container
├── Dockerfile.iot                # IoT device container
└── router_scripts/
    ├── setup_nat.sh              # NAT/iptables configuration
    ├── transparent_proxy.py      # Stealth LAN proxy
    ├── dns_proxy.py              # DNS blacklist proxy
    ├── manage_blacklist.py       # Blacklist management CLI
    ├── apply_blacklist.py        # Apply iptables rules
    ├── packet_logger.py          # ARP/DHCP logging
    └── blacklist.json            # Per-device rules
```

## Usage

### Start Network
```bash
sudo python3 network_setup.py
```

### Onboard Devices
```bash
containernet> py net.onboard_device('SmartTV')
containernet> py net.onboard_device('PC')
```

### Test Connectivity
```bash
containernet> PC ping -c 3 8.8.8.8           # WAN
containernet> PC ping -c 3 10.0.0.187        # LAN (SmartTV)
containernet> PC arp-scan --interface=eth1 --localnet  # Discovery
```

### Block/Unblock IPs
```bash
containernet> py net.block_ip('SmartTV', '10.0.0.160')    # Block PC from SmartTV
containernet> py net.unblock_ip('SmartTV', '10.0.0.160')  # Unblock
containernet> py net.show_blacklist()                      # View rules
```

### View Logs
```bash
containernet> py net.show_router_logs()
containernet> router cat /var/log/blacklist_encounters.log
containernet> router tail -20 /var/log/transparent_proxy.log
```

## Verification Results

| Feature | Status | Test |
|---------|--------|------|
| WAN Connectivity | ✅ | `ping 8.8.8.8` - 0% loss |
| DNS Resolution | ✅ | `nslookup google.com` |
| LAN-to-LAN | ✅ | `ping 10.0.0.x` - 0% loss |
| Stealth ARP | ✅ | `arp-scan` shows real MACs |
| LAN Blocking | ✅ | Blocked device hidden from ARP |
| Port Security | ✅ | Spoofed MACs dropped |
| Logging | ✅ | All blocks logged |

## Design Decisions

1. **Why `mod_dl_dst` instead of ARP poisoning?**
   - ARP poisoning is detectable via `arp-scan`
   - `mod_dl_dst` is invisible at Layer 2
   - Stealth: devices see real MACs but traffic is intercepted

2. **Why block LAN→LAN in kernel?**
   - Kernel would forward packets directly, bypassing proxy
   - Blocking forces all LAN traffic through proxy for inspection
   - Explicit NAT gateway exception prevents breaking WAN

3. **Why cache flow decisions?**
   - Avoid re-checking blacklist for every packet
   - Cache invalidated on config change
   - Significant performance improvement for high traffic

## Requirements Met

All requirements from `todo.md`:

- ✅ Containernet with Controller and Switch
- ✅ Router container (10.0.0.1) as default gateway
- ✅ Four IoT containers (SmartTV, Bulb, Fridge, PC)
- ✅ NAT bridge for internet access
- ✅ Dynamic onboarding (devices start disconnected)
- ✅ NAT Masquerading with IP forwarding
- ✅ Intelligent logging (Scapy-based)
- ✅ DNS forwarding (dnsmasq)

**Additional features:**
- ✅ Stealth ARP (undetectable interception)
- ✅ Per-device IP/domain blacklisting
- ✅ LAN isolation and blocking
- ✅ Port security (anti-spoofing)
- ✅ Comprehensive logging

## Security Agents

### Agent 1: VMA (Vulnerability Management Agent)
Location: `/agents/vma_agent.py`

**Features:**
- Port scanning with service detection
- NVD CVE lookup with strict version matching
- CPE-based vulnerability correlation
- Description relevance filtering (removes device-specific false positives)

**CLI Commands:**
```python
net.scan_device('SmartTV')              # Scan device for vulnerabilities
net.scan_device('SmartTV', aggressive=True)  # Aggressive scan
net.scan_ip('10.0.0.10')                # Scan any IP
net.scan_all_devices()                  # Scan all onboarded devices
```

### Agent 2: DRSPA (Device Risk Scoring & Protection Agent)
Location: `/agents/drspa_agent.py`

**Features:**
- Real-time traffic monitoring with Scapy
- Exploit signature detection (FTP, SSH, Telnet, HTTP, SMB)
- Redis-based persistent storage
- Device risk scoring algorithm
- Integration with VMA CVE results

**CLI Commands:**
```python
net.full_security_scan('Laptop')        # Full VMA scan + DRSPA risk score
net.drspa_dashboard()                   # Show risk dashboard for all devices
net.drspa_risk('SmartTV')               # Show specific device risk details
net.drspa_monitor(60)                   # Monitor traffic for 60 seconds
net.drspa_exploits('SmartTV')           # Show exploit attempts for device
net.drspa_register_device('Laptop')     # Manually register device
net.drspa_import_scan('Laptop', scan_results)  # Import VMA scan results
```

**Risk Scoring Algorithm:**
- Base score: 10 points
- CVE penalties: -1 to -4 per CVE based on severity
- Exploit penalties: -3 per detected exploit attempt
- Suspicious traffic: -0.1 to -0.5 per event
- Final score clamped to 0-10 range

**Exploit Signatures:**
| Service | Detection Pattern |
|---------|------------------|
| FTP | ProFTPD mod_copy, anonymous access, brute force |
| SSH | Root login attempts, key scanning, version probing |
| Telnet | Root/admin brute force, command injection |
| HTTP | SQL injection, XSS, path traversal, command injection |
| SMB | MS17-010, pipe attacks, null sessions |
