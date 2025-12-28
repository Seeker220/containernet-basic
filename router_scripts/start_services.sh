#!/bin/bash
# Router startup script - initializes all router services

echo "🚀 Starting Router Services..."

# Start dnsmasq (DHCP only)
echo "  Starting DHCP server..."
dnsmasq

# Start packet logger
echo "  Starting packet logger..."
python3 /usr/local/bin/packet_logger.py > /var/log/packet_logger.out 2>&1 &

# Start DNS proxy
echo "  Starting DNS proxy..."
python3 /usr/local/bin/dns_proxy.py > /var/log/dns_proxy.out 2>&1 &

# Start IP blacklist manager
echo "  Starting IP blacklist manager..."
python3 /usr/local/bin/apply_blacklist.py > /var/log/blacklist_manager.out 2>&1 &

# Start web dashboard
echo "  Starting web dashboard on port 8080..."
python3 /usr/local/bin/dashboard.py > /var/log/dashboard.out 2>&1 &

sleep 2

echo "✅ All services started!"
echo "📊 Dashboard: http://10.0.0.1:8080"
echo "📡 Router IP: 10.0.0.1"

# Keep container running
tail -f /dev/null
