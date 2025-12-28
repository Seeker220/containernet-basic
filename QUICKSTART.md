# Quick Start Guide

## 🚀 Start in 2 Minutes

### 1. Start Network
```bash
sudo python3 network_setup.py
```

### 2. Onboard Devices
```bash
containernet> py net.onboard_device('PC')
containernet> py net.onboard_device('SmartTV')
```

### 3. Test Everything Works
```bash
# WAN connectivity
containernet> PC ping -c 3 8.8.8.8

# LAN connectivity
containernet> PC ping -c 3 10.0.0.187

# Device discovery (stealth - shows real MACs)
containernet> PC arp-scan --interface=eth1 --localnet
```

## 🛡️ Security Features

### Block a Device
```bash
# Block PC from SmartTV's view
containernet> py net.block_ip('SmartTV', '10.0.0.160')

# Verify: SmartTV can't see PC anymore
containernet> SmartTV arp-scan --interface=eth1 --localnet
# Only shows router, not PC!
```

### View Logs
```bash
containernet> py net.show_router_logs()
containernet> router cat /var/log/blacklist_encounters.log
```

### Unblock
```bash
containernet> py net.unblock_ip('SmartTV', '10.0.0.160')
```

## 📋 Command Reference

| Command | What it does |
|---------|-------------|
| `py net.onboard_device('X')` | Connect device X |
| `py net.block_ip('X', 'IP')` | Block IP for device X |
| `py net.unblock_ip('X', 'IP')` | Unblock IP |
| `py net.show_blacklist()` | Show all block rules |
| `py net.show_router_logs()` | Show security logs |

## 🧹 Cleanup
```bash
containernet> exit
sudo mn -c
```

## 📚 More Info
- [IMPLEMENTATION.md](IMPLEMENTATION.md) - How it works under the hood
- [README.md](README.md) - Full documentation
