# Containernet Intelligent Router Setup - Testing Guide

This guide explains how to set up, run, and test the Containernet network with an intelligent router and IoT devices.

## Prerequisites

1. **Containernet Installation**: You need Containernet installed on your system
   - Follow installation guide at: https://containernet.github.io/
   - Or use the official containernet VM/Docker image

2. **Required packages**:
   ```bash
   sudo apt-get install docker.io python3-pip
   sudo pip3 install containernet
   ```

## Architecture

The network consists of:
- **Router Container**: Acts as gateway (10.0.0.1) with NAT, DNS forwarding, and packet logging
- **SmartTV Container**: IoT device (10.0.0.10)
- **Bulb Container**: IoT device (10.0.0.20)
- **Fridge Container**: IoT device (10.0.0.30)
- **PC Container**: IoT device (10.0.0.40)
- **NAT Bridge**: Connects virtual network to host WAN for internet access

## Quick Start

### 1. Start the Network

Run the main script with sudo (required for Containernet):

```bash
sudo python3 network_setup.py
```

This will:
- Build the Docker images for router and IoT devices
- Create the virtual network with a switch and controller
- Start the router container and configure NAT/DNS
- Create IoT device containers (initially disconnected)
- Auto-onboard the SmartTV as a demonstration
- Launch the Mininet CLI

### 2. Using the Mininet CLI

Once in the CLI, you can:

#### View network topology:
```
mininet> nodes
mininet> net
mininet> links
```

#### Execute commands in containers:
```
mininet> router ifconfig
mininet> SmartTV ping -c 3 10.0.0.1
```

#### Access container shells:
```
mininet> xterm router
mininet> xterm SmartTV
```

## Dynamic Device Onboarding

Devices start disconnected from the network. You can onboard them dynamically:

### Method 1: Using Python in CLI

From the Mininet CLI, press Ctrl+Z to pause, then:

```bash
mininet> py net.onboard_device('Bulb')
mininet> py net.onboard_device('Fridge')
mininet> py net.onboard_device('PC')
```

### Method 2: Using helper script

Create a helper script or use the Python interpreter:

```python
# In the CLI
mininet> py
>>> net.onboard_device('Bulb')
>>> net.onboard_device('Fridge')
>>> net.onboard_device('PC')
>>> exit()
```

### What happens during onboarding:
1. Device is linked to the switch
2. IP address is configured (static assignment)
3. Default gateway is set to router (10.0.0.1)
4. DNS is configured (router + 8.8.8.8)
5. ARP announcement is sent
6. Connection to router is tested

## Testing Connectivity

### Test 1: Verify Device is Onboarded

```bash
mininet> SmartTV ifconfig
# Should show eth0 with IP 10.0.0.10

mininet> SmartTV ip route
# Should show default via 10.0.0.1
```

### Test 2: Test Router Connectivity

```bash
mininet> SmartTV ping -c 3 10.0.0.1
# Should receive replies from router
```

### Test 3: Test Internet Connectivity

```bash
mininet> SmartTV ping -c 3 8.8.8.8
# Should receive replies from Google DNS

mininet> SmartTV ping -c 3 google.com
# Should resolve and ping successfully
```

### Test 4: Test DNS Resolution

```bash
mininet> SmartTV nslookup google.com
# Should resolve to IP addresses

mininet> SmartTV cat /etc/resolv.conf
# Should show nameserver 10.0.0.1 and 8.8.8.8
```

### Test 5: Test HTTP Access

```bash
mininet> SmartTV curl -I http://www.google.com
# Should return HTTP headers

mininet> SmartTV curl http://ipinfo.io/ip
# Should return your public IP
```

### Test 6: Automated Testing

Use the built-in test function:

```bash
mininet> py net.test_device_connectivity('SmartTV')
```

This runs comprehensive tests including:
- Router ping test
- DNS resolution test
- Internet connectivity test
- HTTP access test

## Device Discovery on LAN

### From any onboarded device:

#### View ARP table:
```bash
mininet> SmartTV arp -a
# Shows known devices on the network
```

#### Scan network:
```bash
mininet> py net.discover_devices('SmartTV')
# Performs ping sweep and displays alive hosts
```

#### Manual ping sweep:
```bash
mininet> SmartTV for i in {1..40}; do ping -c 1 -W 1 10.0.0.$i 2>&1 | grep "64 bytes" && echo "10.0.0.$i is alive"; done
```

#### Using ARP scan (if installed):
```bash
# First exec into container
mininet> xterm SmartTV

# In the xterm window:
root@SmartTV# arp-scan --interface=eth0 --localnet
```

## Router Logs and Monitoring

### View Onboarding Logs

The router logs all ARP and DHCP packets (though we use static IPs, ARP is still logged):

```bash
mininet> py net.show_router_logs()
```

Or directly:
```bash
mininet> router cat /var/log/onboarding.log
```

### View DNS Query Logs

```bash
mininet> router tail -f /var/log/dnsmasq.log
# Shows real-time DNS queries from devices
```

### View NAT/iptables Rules

```bash
mininet> router iptables -t nat -L -v
mininet> router iptables -L -v
```

### Check IP Forwarding

```bash
mininet> router sysctl net.ipv4.ip_forward
# Should return: net.ipv4.ip_forward = 1
```

## Advanced Usage

### Monitor Traffic from Router

```bash
mininet> xterm router

# In router terminal:
root@router# tcpdump -i eth0 -n
# Shows all traffic passing through router
```

### Test Inter-Device Communication

```bash
# After onboarding multiple devices:
mininet> py net.onboard_device('Bulb')
mininet> py net.onboard_device('Fridge')

# Ping from one device to another:
mininet> SmartTV ping -c 3 10.0.0.20
# SmartTV pinging Bulb

mininet> Bulb ping -c 3 10.0.0.30
# Bulb pinging Fridge
```

### Custom DNS Testing

```bash
# Query through router DNS:
mininet> SmartTV dig @10.0.0.1 google.com

# Query external DNS directly:
mininet> SmartTV dig @8.8.8.8 google.com
```

### Bandwidth Testing

```bash
# Install iperf in containers if needed, or use curl for simple tests:
mininet> SmartTV curl -o /dev/null http://speedtest.tele2.net/1MB.zip
```

## Troubleshooting

### Issue: Device can't reach internet

**Check 1**: Verify NAT is working on router
```bash
mininet> router iptables -t nat -L -v
# Should show MASQUERADE rule
```

**Check 2**: Verify IP forwarding is enabled
```bash
mininet> router sysctl net.ipv4.ip_forward
# Should return 1
```

**Check 3**: Verify default route on device
```bash
mininet> SmartTV ip route
# Should show: default via 10.0.0.1
```

**Check 4**: Verify host has internet
```bash
# Exit mininet and check on host:
ping 8.8.8.8
```

### Issue: DNS resolution fails

**Check 1**: Verify dnsmasq is running
```bash
mininet> router ps aux | grep dnsmasq
```

**Check 2**: Restart dnsmasq if needed
```bash
mininet> router killall dnsmasq
mininet> router dnsmasq
```

**Check 3**: Verify resolv.conf on device
```bash
mininet> SmartTV cat /etc/resolv.conf
# Should contain: nameserver 10.0.0.1
```

### Issue: Device not getting IP after onboarding

**Check 1**: Verify link was created
```bash
mininet> links
# Should show link between device and switch
```

**Check 2**: Manually configure
```bash
mininet> SmartTV ip addr add 10.0.0.10/24 dev eth0
mininet> SmartTV ip link set eth0 up
mininet> SmartTV ip route add default via 10.0.0.1
```

## Cleanup

To stop the network:

```bash
# In Mininet CLI:
mininet> exit

# Or press Ctrl+D
```

To clean up Docker containers and networks:

```bash
sudo mn -c
docker system prune -f
```

## Files and Directory Structure

```
containernet-basic/
├── network_setup.py          # Main Containernet script
├── dockerfiles/
│   ├── Dockerfile.router     # Router container definition
│   └── Dockerfile.iot        # IoT device container definition
├── router_scripts/
│   ├── setup_nat.sh          # NAT configuration script
│   └── packet_logger.py      # Packet logging script
├── TESTING.md                # This file
├── README.md                 # Project overview
└── todo.md                   # Technical requirements
```

## Expected Output Examples

### Successful Onboarding:
```
*** Onboarding SmartTV...
  Linking SmartTV to switch...
  Setting IP address to 10.0.0.10/24...
  Setting default gateway to 10.0.0.1...
  Configuring DNS...
  Announcing presence on network...
*** SmartTV onboarded successfully!
    IP: 10.0.0.10
    Gateway: 10.0.0.1
  Testing connectivity to router...
  ✓ Router reachable
```

### Successful Internet Test:
```
mininet> SmartTV ping -c 3 google.com
PING google.com (172.217.164.46) 56(84) bytes of data.
64 bytes from lga25s61-in-f14.1e100.net (172.217.164.46): icmp_seq=1 ttl=116 time=10.2 ms
64 bytes from lga25s61-in-f14.1e100.net (172.217.164.46): icmp_seq=2 ttl=116 time=10.1 ms
64 bytes from lga25s61-in-f14.1e100.net (172.217.164.46): icmp_seq=3 ttl=116 time=10.3 ms

--- google.com ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2003ms
rtt min/avg/max/mdev = 10.117/10.231/10.342/0.093 ms
```

### Router Logs Example:
```
[2024-01-15 10:30:45] Packet logger started - monitoring ARP and DHCP packets
[2024-01-15 10:31:02] ARP Request: MAC=02:42:ac:11:00:03, IP=10.0.0.10, Requesting=10.0.0.1
[2024-01-15 10:31:02] ARP Reply: MAC=02:42:ac:11:00:02, IP=10.0.0.1
[2024-01-15 10:32:15] ARP Request: MAC=02:42:ac:11:00:04, IP=10.0.0.20, Requesting=10.0.0.1
```

## Summary

This setup provides a complete virtualized network environment with:
- ✓ Dynamic device onboarding
- ✓ Internet access via NAT
- ✓ DNS resolution
- ✓ Device discovery capabilities
- ✓ Comprehensive logging
- ✓ Router functionality (NAT, DNS forwarding, packet logging)

All requirements from the problem statement are implemented and testable!
