#!/bin/bash
# NAT masquerading setup script for the router

# Enable IP forwarding
sysctl -w net.ipv4.ip_forward=1

# Disable ICMP Redirects (Silence Noise)
sysctl -w net.ipv4.conf.all.send_redirects=0
sysctl -w net.ipv4.conf.default.send_redirects=0
sysctl -w net.ipv4.conf.eth0.send_redirects=0
sysctl -w net.ipv4.conf.router-eth0.send_redirects=0 || echo "Sysctl failed, using iptables fallback"

# Block ICMP Redirects via iptables (Fallback)
iptables -A OUTPUT -p icmp --icmp-type redirect -j DROP


# Set up NAT masquerading on eth0 (the interface connected to the internet)
iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE

# Allow forwarding
# Allow forwarding from LAN (router-eth0) to WAN (eth0)
iptables -A FORWARD -i router-eth0 -o eth0 -j ACCEPT

# Block kernel from forwarding WAN→LAN traffic (Proxy handles this with MAC rewriting)
# This prevents packet duplication when both Kernel and Proxy forward the same packets
iptables -A FORWARD -i eth0 -o router-eth0 -j DROP

# Block kernel from forwarding LAN→LAN traffic (Proxy handles inter-device communication)
# This must use IP-based filtering, not interface-based, because NAT gateway (10.0.0.254) 
# is also on router-eth0 and we DON'T want to block traffic to NAT.
# Only block traffic from LAN devices (10.0.0.0/24) to other LAN devices (10.0.0.0/24)
# but exclude NAT gateway (10.0.0.254) as destination.
iptables -A FORWARD -i router-eth0 -o router-eth0 -d 10.0.0.254 -j ACCEPT  # Allow NAT traffic
iptables -A FORWARD -i router-eth0 -o router-eth0 -s 10.0.0.0/24 -d 10.0.0.0/24 -j DROP

echo "NAT setup complete!"
echo "IP forwarding enabled"
echo "iptables rules configured"
