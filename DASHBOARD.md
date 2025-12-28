# Router Control Dashboard Documentation

## Overview

The Router Control Dashboard is a modern, web-based interface for managing the Containernet router and IoT devices. It provides real-time monitoring, security controls, and comprehensive logging capabilities.

## Features

### 🎨 Modern UI Design
- **Gradient-based color scheme**: Beautiful purple and blue gradients
- **Responsive cards**: Interactive stat cards with hover effects
- **Smooth animations**: Polished transitions and transforms
- **Mobile-friendly**: Responsive grid layout that adapts to screen size

### 📊 Real-time Monitoring
- **Device Status**: See all IoT devices with online/offline indicators
- **Live Statistics**: 
  - Total devices count
  - Online devices count
  - Blocked domains count
  - Blocked IPs count
- **Auto-refresh**: Updates every 5 seconds automatically

### 🛡️ Security Management
- **Domain Blocking**: Block websites by domain name (e.g., netflix.com)
- **IP Blocking**: Block specific IP addresses
- **Per-device Rules**: Configure blocking rules for each device independently
- **Quick Toggle**: Easily add or remove blocking rules

### 📋 System Logs
- **Traffic Logs**: Monitor network traffic metadata
- **DNS Logs**: View DNS query logs
- **Blacklist Logs**: See when devices attempt to access blocked resources
- **Filtered Views**: Show all logs or filter by type
- **Live Updates**: Logs update in real-time

## Access

### URL
```
http://10.0.0.1:8080
```

### From Host Machine
If you're running Containernet on your local machine, you can access the dashboard from your host browser at the router's IP.

### From IoT Devices
Once devices are onboarded to the network, they can access the dashboard directly:
```bash
containernet> SmartTV curl http://10.0.0.1:8080
```

## Usage Guide

### 1. Viewing Device Status

The main dashboard displays all devices in card format:
- **Green cards**: Device is online and reachable
- **Gray cards**: Device is offline or not connected
- Each card shows: Device name, IP address, MAC address, and status badge

### 2. Blocking Resources

To block a domain or IP:

1. **Select Device**: Choose the target device from the dropdown (SmartTV, Bulb, Fridge, or PC)
2. **Choose Type**: Select "Domain" or "IP Address"
3. **Enter Value**: Type the domain (e.g., `facebook.com`) or IP (e.g., `1.1.1.1`)
4. **Click Block**: Press the "🚫 Block" button

The system will:
- Add the rule to the blacklist
- Apply it immediately (DNS blocks are instant, IP blocks apply within 30 seconds)
- Show a success notification
- Update the statistics

### 3. Unblocking Resources

To unblock:

1. Select the same device
2. Choose the same type (domain or IP)
3. Enter the exact value that was blocked
4. Click the "✅ Unblock" button

### 4. Viewing Device Details

Click "📊 Show Details" after selecting a device to see:
- Complete device information
- All blocked domains for that device
- All blocked IPs for that device

### 5. Monitoring Logs

Use the log filter buttons to view:
- **All Logs**: Everything combined
- **Traffic**: Network traffic metadata
- **DNS**: DNS query logs
- **Blacklist**: Attempts to access blocked resources

Logs auto-scroll to the latest entries and are color-coded:
- 🔵 Blue: Traffic logs
- 🟢 Green: DNS logs
- 🔴 Red: Blacklist encounters

## API Endpoints

The dashboard is powered by a RESTful API:

### GET /api/status
Returns overall system status including device states and statistics.

**Response:**
```json
{
  "devices": {
    "SmartTV": {
      "ip": "10.0.0.10",
      "mac": "bc:e1:43:00:00:10",
      "online": true,
      "status": "Online"
    }
  },
  "stats": {
    "total_devices": 4,
    "online_devices": 2,
    "blocked_domains": 5,
    "blocked_ips": 3
  },
  "timestamp": "2024-01-01T12:00:00"
}
```

### GET /api/devices
Returns detailed device information including blacklist rules.

### GET /api/logs?type=all&limit=50
Returns log entries filtered by type.

**Parameters:**
- `type`: `all`, `traffic`, `dns`, or `blacklist`
- `limit`: Number of log entries to return (default: 50)

### POST /api/blacklist
Add or remove blocking rules.

**Request Body:**
```json
{
  "action": "add",
  "device": "SmartTV",
  "type": "domain",
  "value": "netflix.com"
}
```

**Parameters:**
- `action`: `add` or `remove`
- `device`: Device name
- `type`: `domain` or `ip`
- `value`: Domain name or IP address

### GET /api/blacklist
Returns the current blacklist configuration for all devices.

### GET /api/stats/traffic
Returns traffic statistics summary.

### POST /api/execute
Execute whitelisted commands on the router (for diagnostic purposes).

**Allowed Commands:**
- `arp`: View ARP table
- `ifconfig`: Show network interfaces
- `route`: Display routing table
- `iptables`: Show firewall rules
- `ping_test`: Test internet connectivity

## Technical Details

### Backend
- **Framework**: Flask (Python 3)
- **Port**: 8080
- **Host**: 0.0.0.0 (accessible from all interfaces)
- **CORS**: Enabled for cross-origin requests

### Frontend
- **Pure HTML/CSS/JavaScript**: No external frameworks
- **Auto-refresh**: 5-second polling interval
- **Responsive**: CSS Grid for flexible layouts

### Integration
The dashboard integrates with existing router services:
- Reads from blacklist.json
- Parses log files from /var/log/
- Executes manage_blacklist.py for rule changes
- Checks device connectivity via ping

## Troubleshooting

### Dashboard not loading
1. Check if the router container is running:
   ```bash
   sudo docker ps | grep router
   ```

2. Check dashboard logs:
   ```bash
   containernet> router cat /var/log/dashboard.out
   ```

3. Verify Flask is running:
   ```bash
   containernet> router ps aux | grep dashboard
   ```

### Devices not showing as online
- Ensure devices are properly onboarded
- Check network connectivity
- Verify the router can ping devices

### Blocking rules not applying
- DNS blocks: Instant (devices must use router's DNS)
- IP blocks: Apply within 30 seconds (polling interval)
- Check that the blacklist file is being updated:
  ```bash
  containernet> router cat /usr/local/bin/blacklist.json
  ```

### Logs not updating
- Verify log files exist in /var/log/
- Check permissions on log files
- Ensure logging services are running

## Security Considerations

### Access Control
The dashboard currently has no authentication. In production:
- Add HTTP Basic Auth or OAuth
- Limit access to trusted networks
- Use HTTPS with valid certificates

### Input Validation
The dashboard validates inputs:
- Device names must exist in configuration
- Domains and IPs are checked for basic format
- Commands are whitelisted (no arbitrary execution)

### File Permissions
- Log files: Read-only for dashboard
- Blacklist file: Read/write with file locking

## Customization

### Changing Colors
Edit `templates/dashboard.html` and modify the gradient definitions:
```css
.stat-card.gradient-1 {
    background: linear-gradient(135deg, #YOUR_COLOR1 0%, #YOUR_COLOR2 100%);
}
```

### Adding New Stats
1. Add API endpoint in `dashboard.py`
2. Create stat card in HTML
3. Update JavaScript to fetch and display data

### Custom Commands
Add to the `allowed_commands` dictionary in `dashboard.py`:
```python
allowed_commands = {
    'your_command': ['command', 'args']
}
```

## Performance

### Resource Usage
- CPU: Minimal (Flask in production mode)
- Memory: ~50MB
- Network: Negligible (REST API calls only)

### Scalability
- Supports up to 100 devices efficiently
- Log files should be rotated to prevent disk fill
- Consider caching for high-traffic scenarios

## Future Enhancements

Planned features:
- [ ] WebSocket support for true real-time updates
- [ ] User authentication and role-based access
- [ ] Historical data and charts
- [ ] Network topology visualization
- [ ] Packet capture interface
- [ ] Alert notifications
- [ ] Export logs to CSV/JSON
- [ ] Dark mode toggle
- [ ] Mobile app version
