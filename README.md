# Containernet Intelligent Router Setup

A virtualized network environment using Containernet with an intelligent router and IoT devices supporting dynamic onboarding, NAT, DNS forwarding, and comprehensive logging.

## Overview

This project implements a complete Containernet-based network simulation featuring:

- **Intelligent Router**: Docker container acting as a gateway with NAT, DNS forwarding (dnsmasq), and packet logging (Scapy)
- **IoT Devices**: Four containerized devices (SmartTV, Bulb, Fridge, PC) that can be dynamically onboarded
- **Dynamic Onboarding**: Devices start disconnected and can be connected to the network at runtime
- **Internet Access**: Full NAT support to access external internet via host WAN
- **Device Discovery**: Tools to discover and communicate with devices on the LAN
- **Comprehensive Logging**: Router logs all ARP and DHCP activity with timestamps and MAC addresses

## Features

✅ **Dynamic Device Onboarding** - Connect devices to the router at runtime  
✅ **NAT Masquerading** - Internet access from all containers via host WAN  
✅ **DNS Forwarding** - Local DNS server with upstream forwarding to 8.8.8.8  
✅ **Packet Logging** - Real-time ARP and DHCP packet logging with Scapy  
✅ **Device Discovery** - ARP scanning and ping sweeps to find LAN devices  
✅ **Full Router Features** - IP forwarding, iptables rules, DNS queries  

## Quick Start

```bash
# Clone the repository
git clone https://github.com/Seeker220/containernet-basic.git
cd containernet-basic

# Validate your environment (optional but recommended)
sudo ./validate_setup.sh

# Run the network (requires sudo and Containernet installed)
sudo python3 network_setup.py
```

> 📖 **New to this project?** Check out [QUICKSTART.md](QUICKSTART.md) for a 5-minute guide!

Once in the Mininet CLI:

```bash
# Onboard devices
mininet> py net.onboard_device('Bulb')
mininet> py net.onboard_device('Fridge')
mininet> py net.onboard_device('PC')

# Test connectivity
mininet> SmartTV ping -c 3 google.com
mininet> Bulb ping -c 3 10.0.0.1

# View router logs
mininet> py net.show_router_logs()

# Discover devices
mininet> py net.discover_devices('SmartTV')
```

## Architecture

```
                    Internet
                       |
                       | (NAT)
                       |
                   [Router]
                  10.0.0.1
                     |
                  [Switch]
                     |
      +--------------+---------------+--------------+
      |              |               |              |
  [SmartTV]      [Bulb]         [Fridge]         [PC]
  10.0.0.10     10.0.0.20       10.0.0.30      10.0.0.40
```

## Network Configuration

- **Network**: 10.0.0.0/24
- **Router**: 10.0.0.1 (gateway)
- **SmartTV**: 10.0.0.10
- **Bulb**: 10.0.0.20
- **Fridge**: 10.0.0.30
- **PC**: 10.0.0.40
- **NAT**: 10.0.0.254 (bridge to host)

## Requirements

- Containernet (https://containernet.github.io/)
- Docker
- Python 3
- Linux host with network access

## Documentation

- **[QUICKSTART.md](QUICKSTART.md)**: Quick start guide - get running in 5 minutes!
- **[TESTING.md](TESTING.md)**: Comprehensive testing guide with examples
- **[TEST_SEQUENCE.sh](TEST_SEQUENCE.sh)**: Detailed test sequence with expected outputs
- **[IMPLEMENTATION.md](IMPLEMENTATION.md)**: Complete implementation summary
- **[VERIFICATION.md](VERIFICATION.md)**: Requirements verification checklist
- **[todo.md](todo.md)**: Technical requirements and specifications

## Project Structure

```
containernet-basic/
├── network_setup.py          # Main Containernet script
├── dockerfiles/
│   ├── Dockerfile.router     # Router container with NAT/DNS/logging
│   └── Dockerfile.iot        # IoT device container
├── router_scripts/
│   ├── setup_nat.sh          # NAT masquerading setup
│   └── packet_logger.py      # Scapy-based packet logger
├── TESTING.md                # Testing guide
├── README.md                 # This file
└── todo.md                   # Technical specifications
```

## Key Components

### Router Container
- **Base Image**: Ubuntu 20.04
- **Services**: 
  - NAT masquerading via iptables
  - DNS forwarding via dnsmasq
  - Packet logging via Scapy
- **Logs**:
  - `/var/log/onboarding.log` - ARP/DHCP activity
  - `/var/log/dnsmasq.log` - DNS queries

### IoT Containers
- **Base Image**: Ubuntu 20.04
- **Tools**: iproute2, ping, curl, net-tools, dnsutils, arp-scan
- **Networking**: Static IP assignment, configurable at runtime

## Testing

See [TESTING.md](TESTING.md) for detailed testing procedures including:
- Device onboarding tests
- Connectivity tests (router, internet, DNS)
- Device discovery on LAN
- Router log verification
- Troubleshooting guide

## Implementation Details

### Dynamic Onboarding Process

When you onboard a device:
1. Link is created between device and switch
2. IP address is configured (static)
3. Default route set to router (10.0.0.1)
4. DNS configured (router + fallback to 8.8.8.8)
5. ARP announcement sent to router
6. Connectivity test performed

### Router Services

The router automatically starts:
- **NAT**: IP forwarding + iptables MASQUERADE
- **DNS**: dnsmasq listening on 10.0.0.1
- **Logging**: Scapy packet sniffer in background

### Internet Access

All devices access internet through:
1. Default route → Router (10.0.0.1)
2. Router NAT → NAT bridge (10.0.0.254)
3. NAT bridge → Host WAN → Internet

## License

This project is open source and available for educational purposes.

## Authors

Created as part of an intelligent router virtualization project using Containernet.
