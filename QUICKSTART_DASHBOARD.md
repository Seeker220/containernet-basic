# Quick Start Guide - Router Dashboard

## Starting the Network with Dashboard

1. **Build and Start the Network**:
   ```bash
   sudo python3 network_setup.py
   ```

2. **Wait for Services to Initialize**:
   The CLI will show when all services are ready, including:
   ```
   ✓ Dashboard available at http://10.0.0.1:8080
   ```

3. **Onboard a Device** (from CLI):
   ```bash
   containernet> py net.onboard_device('SmartTV')
   ```

4. **Access the Dashboard**:
   - The dashboard is now accessible at `http://10.0.0.1:8080`
   - From an onboarded device:
     ```bash
     containernet> SmartTV curl http://10.0.0.1:8080
     ```

## Dashboard Quick Actions

### Block a Website
1. Select device (e.g., "SmartTV")
2. Keep "Domain" selected
3. Enter domain: `netflix.com`
4. Click "🚫 Block"
5. SmartTV will now get NXDOMAIN when trying to access Netflix

### View Logs
1. Click log type buttons: "All Logs", "Traffic", "DNS", or "Blacklist"
2. Logs auto-refresh every 5 seconds
3. Scroll down to see latest entries

### Monitor Device Status
- Dashboard shows all 4 devices (SmartTV, Bulb, Fridge, PC)
- Green cards = Online
- Gray cards = Offline
- Each card shows IP and MAC address

## Example Workflow

```bash
# Start the network
sudo python3 network_setup.py

# In CLI, onboard devices
containernet> py net.onboard_device('SmartTV')
containernet> py net.onboard_device('Bulb')

# Access dashboard from SmartTV
containernet> SmartTV curl -s http://10.0.0.1:8080 | grep -o '<title>.*</title>'

# Use Python API to block content
containernet> py net.block_domain('SmartTV', 'facebook.com')

# Test the block
containernet> SmartTV ping facebook.com
# Should get: "ping: facebook.com: Name or service not known"

# Or use the web interface at http://10.0.0.1:8080
# - Click on SmartTV in dropdown
# - Enter "facebook.com"
# - Click Block
```

## CLI Enhanced Features

The improved CLI now shows:

```
======================================================================
***                  CONTAINERNET ROUTER CONTROL                    ***
======================================================================

*** 🌐 Web Dashboard: http://10.0.0.1:8080
*** 📡 Router IP: 10.0.0.1
*** 📱 Available devices: ['SmartTV', 'Bulb', 'Fridge', 'PC']

*** 🎯 QUICK START COMMANDS:
***   py net.onboard_device('SmartTV')      - Connect a device
***   py net.test_device_connectivity('SmartTV') - Test connectivity
***   py net.show_router_logs()             - View router logs
***   py net.discover_devices('SmartTV')    - Network discovery

*** 🛡️ SECURITY COMMANDS:
***   py net.block_domain('SmartTV', 'netflix.com')
***   py net.unblock_domain('SmartTV', 'netflix.com')
***   py net.block_ip('SmartTV', '1.1.1.1')
***   py net.unblock_ip('SmartTV', '1.1.1.1')
***   py net.show_blacklist()

*** 💡 STANDARD MININET COMMANDS:
***   nodes                     - List all nodes
***   links                     - Show network links
***   net                       - Display network topology
***   pingall                   - Ping between all hosts
***   xterm <node>              - Open terminal for node
***   <node> <cmd>              - Run command on node
***   exit                      - Stop network and exit

======================================================================
```

## Troubleshooting

### Dashboard not accessible
```bash
# Check if dashboard is running
containernet> router ps aux | grep dashboard

# Check logs
containernet> router cat /var/log/dashboard.out

# Restart dashboard manually
containernet> router python3 /usr/local/bin/dashboard.py &
```

### Devices not showing online
```bash
# Ping from router
containernet> router ping -c 1 10.0.0.10

# Check ARP table
containernet> router arp -a

# Re-onboard device
containernet> py net.onboard_device('SmartTV')
```

## Tips

- **Auto-refresh**: The dashboard updates every 5 seconds automatically
- **Multiple devices**: You can block different content for each device
- **Instant DNS blocks**: Domain blocks take effect immediately
- **IP blocks**: IP blocking may take up to 30 seconds to apply
- **Log viewing**: Use the dashboard for easier log viewing than CLI
- **Quick actions**: Use the refresh button (↻) in bottom-right corner

## Next Steps

1. Explore the dashboard at http://10.0.0.1:8080
2. Try blocking and unblocking various domains
3. Monitor the logs to see when blocks are triggered
4. Experiment with IP blocking
5. Check device details using the "Show Details" button

For more information, see:
- `DASHBOARD.md` - Complete dashboard documentation
- `README.md` - General project information
- `TESTING.md` - Testing procedures
