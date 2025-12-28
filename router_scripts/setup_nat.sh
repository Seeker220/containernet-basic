#!/bin/bash
# NAT masquerading setup script for the router

# Enable IP forwarding
sysctl -w net.ipv4.ip_forward=1

# Disable ICMP Redirects (Silence Noise)
sysctl -w net.ipv4.conf.all.send_redirects=0
sysctl -w net.ipv4.conf.default.send_redirects=0
sysctl -w net.ipv4.conf.eth0.send_redirects=0
sysctl -w net.ipv4.conf.router-eth0.send_redirects=0


# Set up NAT masquerading on eth0 (the interface connected to the internet)
iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE

# Allow forwarding
# Allow forwarding from LAN (router-eth0) to WAN (eth0)
iptables -A FORWARD -i router-eth0 -o eth0 -j ACCEPT

# Allow forwarding from WAN (eth0) to LAN (router-eth0) for established connections
iptables -A FORWARD -i eth0 -o router-eth0 -m state --state RELATED,ESTABLISHED -j ACCEPT

echo "NAT setup complete!"
echo "IP forwarding enabled"
echo "iptables rules configured"
