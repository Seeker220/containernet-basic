#!/bin/bash
# NAT masquerading setup script for the router

# Enable IP forwarding
sysctl -w net.ipv4.ip_forward=1

# Set up NAT masquerading on eth0 (the interface connected to the internet)
iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE

# Allow forwarding
iptables -A FORWARD -i eth0 -o eth0 -m state --state RELATED,ESTABLISHED -j ACCEPT
iptables -A FORWARD -i eth0 -o eth0 -j ACCEPT

echo "NAT setup complete!"
echo "IP forwarding enabled"
echo "iptables rules configured"
