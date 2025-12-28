#!/usr/bin/env python3
"""
Router Control Dashboard - Web-based management interface
Provides a modern UI for managing the Containernet router
"""
from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
import json
import subprocess
import os
import logging
import fcntl
from datetime import datetime

app = Flask(__name__, 
    template_folder='/usr/local/bin/templates',
    static_folder='/usr/local/bin/static')
CORS(app)

# Configuration
BLACKLIST_FILE = "/usr/local/bin/blacklist.json"
DEVICE_IPS = {
    "SmartTV": "10.0.0.10",
    "Bulb": "10.0.0.20",
    "Fridge": "10.0.0.30",
    "PC": "10.0.0.40"
}

# Logging
logging.basicConfig(
    filename='/var/log/dashboard.log',
    level=logging.INFO,
    format='%(asctime)s - %(message)s'
)

def load_blacklist():
    """Load the blacklist configuration"""
    try:
        with open(BLACKLIST_FILE, 'r') as f:
            return json.load(f)
    except Exception as e:
        logging.error(f"Failed to load blacklist: {e}")
        return {}

def save_blacklist(data):
    """Save the blacklist configuration with file locking"""
    try:
        with open(BLACKLIST_FILE, 'w') as f:
            # Acquire exclusive lock to prevent race conditions
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                json.dump(data, f, indent=4)
            finally:
                # Always release the lock
                fcntl.flock(f, fcntl.LOCK_UN)
        return True
    except Exception as e:
        logging.error(f"Failed to save blacklist: {e}")
        return False

def get_device_status():
    """Get the status of all devices"""
    devices = {}
    for device_name, device_ip in DEVICE_IPS.items():
        # Check if device is reachable
        result = subprocess.run(
            ['ping', '-c', '1', '-W', '1', device_ip],
            capture_output=True,
            text=True
        )
        is_online = result.returncode == 0
        
        # Get MAC from ARP table
        mac = None
        try:
            arp_output = subprocess.check_output(['arp', '-n'], text=True)
            for line in arp_output.split('\n'):
                if device_ip in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        mac = parts[2]
                    break
        except Exception:
            pass
        
        devices[device_name] = {
            'ip': device_ip,
            'mac': mac or 'Unknown',
            'online': is_online,
            'status': 'Online' if is_online else 'Offline'
        }
    
    return devices

def get_logs(log_type='all', limit=50):
    """Get logs from the router"""
    logs = []
    
    if log_type in ['all', 'traffic']:
        try:
            with open('/var/log/traffic.log', 'r') as f:
                lines = f.readlines()[-limit:]
                for line in lines:
                    logs.append({'type': 'traffic', 'message': line.strip()})
        except Exception:
            pass
    
    if log_type in ['all', 'dns']:
        try:
            with open('/var/log/dnsmasq.log', 'r') as f:
                lines = f.readlines()[-limit:]
                for line in lines:
                    logs.append({'type': 'dns', 'message': line.strip()})
        except Exception:
            pass
    
    if log_type in ['all', 'blacklist']:
        try:
            with open('/var/log/blacklist_encounters.log', 'r') as f:
                lines = f.readlines()[-limit:]
                for line in lines:
                    logs.append({'type': 'blacklist', 'message': line.strip()})
        except Exception:
            pass
    
    return logs

# Routes
@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('dashboard.html')

@app.route('/api/status')
def api_status():
    """Get overall system status"""
    devices = get_device_status()
    blacklist = load_blacklist()
    
    # Count blocked items
    total_blocked_domains = sum(len(d.get('block_domains', [])) for d in blacklist.values())
    total_blocked_ips = sum(len(d.get('block_ips', [])) for d in blacklist.values())
    
    return jsonify({
        'devices': devices,
        'stats': {
            'total_devices': len(devices),
            'online_devices': sum(1 for d in devices.values() if d['online']),
            'blocked_domains': total_blocked_domains,
            'blocked_ips': total_blocked_ips
        },
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/devices')
def api_devices():
    """Get device list with details"""
    devices = get_device_status()
    blacklist = load_blacklist()
    
    # Merge device status with blacklist info
    for device_name, device_info in devices.items():
        if device_name in blacklist:
            device_info['blocked_domains'] = blacklist[device_name].get('block_domains', [])
            device_info['blocked_ips'] = blacklist[device_name].get('block_ips', [])
        else:
            device_info['blocked_domains'] = []
            device_info['blocked_ips'] = []
    
    return jsonify(devices)

@app.route('/api/logs')
def api_logs():
    """Get logs"""
    log_type = request.args.get('type', 'all')
    try:
        limit = int(request.args.get('limit', 50))
        # Validate limit range
        if limit < 1 or limit > 1000:
            limit = 50
    except (ValueError, TypeError):
        limit = 50
    logs = get_logs(log_type, limit)
    return jsonify(logs)

@app.route('/api/blacklist', methods=['GET', 'POST'])
def api_blacklist():
    """Get or update blacklist"""
    if request.method == 'GET':
        return jsonify(load_blacklist())
    
    elif request.method == 'POST':
        data = request.json
        action = data.get('action')
        device = data.get('device')
        rule_type = data.get('type')  # 'domain' or 'ip'
        value = data.get('value')
        
        if not all([action, device, rule_type, value]):
            return jsonify({'error': 'Missing required parameters'}), 400
        
        blacklist = load_blacklist()
        if device not in blacklist:
            return jsonify({'error': f'Device {device} not found'}), 404
        
        key = 'block_domains' if rule_type == 'domain' else 'block_ips'
        current_list = blacklist[device].get(key, [])
        
        if action == 'add':
            if value not in current_list:
                current_list.append(value)
                blacklist[device][key] = current_list
                if save_blacklist(blacklist):
                    logging.info(f"Added {rule_type} block: {value} for {device}")
                    return jsonify({'success': True, 'message': f'Added {rule_type} block: {value}'})
                else:
                    return jsonify({'error': 'Failed to save blacklist'}), 500
            else:
                return jsonify({'success': True, 'message': f'{value} is already blocked'})
        
        elif action == 'remove':
            if value in current_list:
                current_list.remove(value)
                blacklist[device][key] = current_list
                if save_blacklist(blacklist):
                    logging.info(f"Removed {rule_type} block: {value} for {device}")
                    return jsonify({'success': True, 'message': f'Removed {rule_type} block: {value}'})
                else:
                    return jsonify({'error': 'Failed to save blacklist'}), 500
            else:
                return jsonify({'success': True, 'message': f'{value} was not blocked'})
        
        return jsonify({'error': 'Invalid action'}), 400

@app.route('/api/stats/traffic')
def api_traffic_stats():
    """Get traffic statistics"""
    # Simple traffic stats - count lines in traffic log
    try:
        with open('/var/log/traffic.log', 'r') as f:
            lines = f.readlines()
            
        # Parse basic stats
        total_packets = len(lines)
        recent_packets = len(lines[-100:]) if len(lines) > 100 else len(lines)
        
        return jsonify({
            'total_packets': total_packets,
            'recent_packets': recent_packets,
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/execute', methods=['POST'])
def api_execute():
    """Execute a command on the router"""
    data = request.json
    command = data.get('command')
    
    if not command:
        return jsonify({'error': 'No command provided'}), 400
    
    # Whitelist of allowed commands for security
    allowed_commands = {
        'arp': ['arp', '-a'],
        'ifconfig': ['ifconfig'],
        'route': ['route', '-n'],
        'iptables': ['iptables', '-L', '-n'],
        'ping_test': ['ping', '-c', '3', '8.8.8.8']
    }
    
    if command not in allowed_commands:
        return jsonify({'error': 'Command not allowed'}), 403
    
    try:
        result = subprocess.run(
            allowed_commands[command],
            capture_output=True,
            text=True,
            timeout=10
        )
        return jsonify({
            'output': result.stdout,
            'error': result.stderr,
            'returncode': result.returncode
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    logging.info("Starting Router Dashboard")
    app.run(host='0.0.0.0', port=8080, debug=False)
