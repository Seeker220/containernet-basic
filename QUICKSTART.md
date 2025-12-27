# Quick Start Guide

## 🚀 Getting Started in 5 Minutes

### Prerequisites Check

Run the validation script to check if your system is ready:

```bash
sudo ./validate_setup.sh
```

### Start the Network

```bash
sudo python3 network_setup.py
```

Or use the helper script:

```bash
sudo ./run_network.sh
```

### What Happens?

1. Docker images are built (router and IoT devices)
2. Containernet network starts with:
   - Controller (c0)
   - Switch (s1)
   - Router (10.0.0.1) - already connected
   - 4 IoT devices - NOT connected yet
   - NAT bridge for internet access
3. SmartTV is auto-onboarded as a demo
4. Mininet CLI starts

### First Commands to Try

Once in the Mininet CLI:

```bash
# See all nodes
mininet> nodes

# Check network topology
mininet> net

# Test SmartTV (already onboarded)
mininet> SmartTV ping -c 3 google.com

# Onboard the Bulb
mininet> py net.onboard_device('Bulb')

# Test Bulb connectivity
mininet> Bulb ping -c 3 8.8.8.8

# Onboard remaining devices
mininet> py net.onboard_device('Fridge')
mininet> py net.onboard_device('PC')

# View router logs
mininet> py net.show_router_logs()

# Discover devices from PC
mininet> py net.discover_devices('PC')

# Run comprehensive tests
mininet> py net.test_device_connectivity('SmartTV')
```

### Test Internet Access

```bash
# From any onboarded device:
mininet> SmartTV ping -c 3 8.8.8.8
mininet> Bulb curl http://ipinfo.io/ip
mininet> PC nslookup github.com
```

### Device Discovery

```bash
# View ARP table
mininet> SmartTV arp -a

# Automated discovery
mininet> py net.discover_devices('SmartTV')

# Ping devices
mininet> SmartTV ping -c 3 10.0.0.20  # Ping Bulb from SmartTV
mininet> Bulb ping -c 3 10.0.0.30     # Ping Fridge from Bulb
```

### Check Router Functionality

```bash
# View onboarding logs
mininet> router cat /var/log/onboarding.log

# View DNS query logs
mininet> router tail -20 /var/log/dnsmasq.log

# Check NAT rules
mininet> router iptables -t nat -L

# Check IP forwarding
mininet> router sysctl net.ipv4.ip_forward
```

### Open Container Terminals

```bash
# Open xterm for router
mininet> xterm router

# Open xterm for SmartTV
mininet> xterm SmartTV

# In the xterm windows, you can run any command:
# - tcpdump for traffic monitoring
# - tail -f for log monitoring
# - curl/wget for downloads
# - etc.
```

### Exit

```bash
mininet> exit
```

Clean up (optional):

```bash
sudo mn -c
```

## 📚 Complete Documentation

- **[TESTING.md](TESTING.md)** - Comprehensive testing guide with all test cases
- **[TEST_SEQUENCE.sh](TEST_SEQUENCE.sh)** - Detailed test sequence with expected outputs
- **[README.md](README.md)** - Full project documentation
- **[VERIFICATION.md](VERIFICATION.md)** - Requirements verification checklist

## 🎯 Key Features to Test

1. **Dynamic Onboarding**: Devices start disconnected, connect them with `net.onboard_device()`
2. **Internet Access**: All devices can reach the internet via NAT
3. **DNS Resolution**: Devices can resolve domain names via router's dnsmasq
4. **Device Discovery**: Find other devices on LAN using ARP and ping
5. **Router Logging**: All ARP/DHCP activity is logged with timestamps
6. **Inter-Device Communication**: Devices can ping/communicate with each other

## 🔧 Troubleshooting

### Can't access internet from devices?

```bash
# Check NAT rules on router
mininet> router iptables -t nat -L -v

# Verify IP forwarding
mininet> router sysctl net.ipv4.ip_forward

# Check device route
mininet> SmartTV ip route
```

### DNS not working?

```bash
# Check dnsmasq is running
mininet> router ps aux | grep dnsmasq

# Restart dnsmasq if needed
mininet> router killall dnsmasq
mininet> router dnsmasq

# Check DNS config on device
mininet> SmartTV cat /etc/resolv.conf
```

### Device not onboarding?

```bash
# Try manual onboarding steps
mininet> DeviceName ip addr add 10.0.0.XX/24 dev eth0
mininet> DeviceName ip link set eth0 up
mininet> DeviceName ip route add default via 10.0.0.1
mininet> DeviceName echo 'nameserver 10.0.0.1' > /etc/resolv.conf
```

## 🌟 Example Session

```bash
$ sudo python3 network_setup.py
*** Creating Containernet network
*** Adding controller
*** Adding switch
*** Building router Docker image
[... build output ...]
*** Starting network
*** Auto-onboarding SmartTV for demonstration...
*** SmartTV onboarded successfully!
    IP: 10.0.0.10
    Gateway: 10.0.0.1
  ✓ Router reachable
*** Running CLI

mininet> SmartTV ping -c 1 google.com
PING google.com (142.250.80.46) 56(84) bytes of data.
64 bytes from lga34s32-in-f14.1e100.net: icmp_seq=1 ttl=115 time=11.2 ms
--- google.com ping statistics ---
1 packets transmitted, 1 received, 0% packet loss

mininet> py net.onboard_device('Bulb')
*** Onboarding Bulb...
  Linking Bulb to switch...
  Setting IP address to 10.0.0.20/24...
*** Bulb onboarded successfully!
    IP: 10.0.0.20
  ✓ Router reachable

mininet> Bulb ping -c 1 10.0.0.10
PING 10.0.0.10 (10.0.0.10) 56(84) bytes of data.
64 bytes from 10.0.0.10: icmp_seq=1 ttl=64 time=0.127 ms
--- 10.0.0.10 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss

mininet> py net.show_router_logs()
*** Router Onboarding Logs:
[2024-01-15 10:30:45] Packet logger started
[2024-01-15 10:31:02] ARP Request: MAC=02:42:ac:11:00:03, IP=10.0.0.10, Requesting=10.0.0.1
[2024-01-15 10:32:15] ARP Request: MAC=02:42:ac:11:00:04, IP=10.0.0.20, Requesting=10.0.0.1

mininet> exit
```

## 📞 Support

For issues or questions:
1. Check [TESTING.md](TESTING.md) for detailed troubleshooting
2. Review [TEST_SEQUENCE.sh](TEST_SEQUENCE.sh) for expected outputs
3. Verify requirements with `./validate_setup.sh`

Happy networking! 🎉
