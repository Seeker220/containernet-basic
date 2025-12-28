#!/usr/bin/env python3
"""
Router Control Panel - Web-based management interface
Password-protected dashboard for managing the Containernet router
"""

from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from functools import wraps
import json
import subprocess
import os
from datetime import datetime

app = Flask(__name__)
app.secret_key = os.environ.get('CONTROL_PANEL_SECRET', 'containernet-router-secret-key-change-me')

# Configuration
CONTROL_PANEL_PASSWORD = os.environ.get('CONTROL_PANEL_PASSWORD', 'admin')
BLACKLIST_FILE = "/usr/local/bin/blacklist.json"

# Device IP mappings
DEVICE_IPS = {
    "SmartTV": "10.0.0.10",
    "Bulb": "10.0.0.20",
    "Fridge": "10.0.0.30",
    "PC": "10.0.0.40"
}

# Device MAC addresses
DEVICE_MACS = {
    "SmartTV": "bc:e1:43:00:00:10",
    "Bulb": "24:0a:c4:00:00:20",
    "Fridge": "00:01:02:03:04:05",
    "PC": "00:1b:63:00:00:40"
}

def login_required(f):
    """Decorator to protect routes with password authentication"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('authenticated'):
            return redirect(url_for('login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function

def load_blacklist():
    """Load blacklist configuration from JSON file"""
    try:
        with open(BLACKLIST_FILE, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError:
        return {}

def get_device_status(device_name):
    """Check if a device is currently connected to the network"""
    try:
        # Check if device has IP assigned on any interface
        result = subprocess.run(
            ['docker', 'exec', f'mn.{device_name}', 'ip', 'addr', 'show', 'eth1'],
            capture_output=True,
            text=True,
            timeout=2
        )
        
        if result.returncode == 0 and DEVICE_IPS.get(device_name) in result.stdout:
            return "connected"
        else:
            return "disconnected"
    except Exception:
        return "unknown"

def get_router_logs(log_type='all', limit=50):
    """Retrieve router logs"""
    logs = []
    
    try:
        if log_type in ['all', 'blacklist']:
            result = subprocess.run(
                ['tail', f'-{limit}', '/var/log/blacklist_encounters.log'],
                capture_output=True,
                text=True,
                timeout=2
            )
            if result.returncode == 0 and result.stdout:
                logs.extend([{'type': 'blacklist', 'message': line} for line in result.stdout.strip().split('\n')])
        
        if log_type in ['all', 'dns']:
            result = subprocess.run(
                ['tail', f'-{limit}', '/var/log/dnsmasq.log'],
                capture_output=True,
                text=True,
                timeout=2
            )
            if result.returncode == 0 and result.stdout:
                logs.extend([{'type': 'dns', 'message': line} for line in result.stdout.strip().split('\n')])
        
        if log_type in ['all', 'traffic']:
            result = subprocess.run(
                ['tail', f'-{limit}', '/var/log/traffic.log'],
                capture_output=True,
                text=True,
                timeout=2
            )
            if result.returncode == 0 and result.stdout:
                logs.extend([{'type': 'traffic', 'message': line} for line in result.stdout.strip().split('\n')])
    except Exception as e:
        logs.append({'type': 'error', 'message': f'Error reading logs: {str(e)}'})
    
    return logs

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page"""
    if request.method == 'POST':
        password = request.form.get('password')
        if password == CONTROL_PANEL_PASSWORD:
            session['authenticated'] = True
            next_page = request.args.get('next')
            return redirect(next_page or url_for('dashboard'))
        else:
            flash('Invalid password', 'error')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    """Logout and clear session"""
    session.pop('authenticated', None)
    flash('Logged out successfully', 'success')
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    """Main dashboard"""
    blacklist_data = load_blacklist()
    
    # Get device status
    devices = []
    for device_name in DEVICE_IPS.keys():
        status = get_device_status(device_name)
        device_info = blacklist_data.get(device_name, {})
        devices.append({
            'name': device_name,
            'ip': DEVICE_IPS[device_name],
            'mac': DEVICE_MACS[device_name],
            'status': status,
            'blocked_domains': len(device_info.get('block_domains', [])),
            'blocked_ips': len(device_info.get('block_ips', []))
        })
    
    return render_template('dashboard.html', devices=devices)

@app.route('/devices')
@login_required
def devices():
    """Device management page"""
    blacklist_data = load_blacklist()
    
    devices = []
    for device_name in DEVICE_IPS.keys():
        status = get_device_status(device_name)
        device_info = blacklist_data.get(device_name, {})
        devices.append({
            'name': device_name,
            'ip': DEVICE_IPS[device_name],
            'mac': DEVICE_MACS[device_name],
            'status': status,
            'blocked_domains': device_info.get('block_domains', []),
            'blocked_ips': device_info.get('block_ips', [])
        })
    
    return render_template('devices.html', devices=devices)

@app.route('/device/<device_name>/connect', methods=['POST'])
@login_required
def connect_device(device_name):
    """Connect a device to the network"""
    if device_name not in DEVICE_IPS:
        return jsonify({'success': False, 'message': 'Device not found'}), 404
    
    # This will be handled by triggering the onboard_device command
    # We need to communicate with the main network_setup.py process
    # For now, return a message that it should be done via CLI
    return jsonify({
        'success': False, 
        'message': 'Device connection must be performed via Mininet CLI using: py net.onboard_device("{}")'.format(device_name)
    }), 501

@app.route('/device/<device_name>/disconnect', methods=['POST'])
@login_required
def disconnect_device(device_name):
    """Disconnect a device from the network"""
    if device_name not in DEVICE_IPS:
        return jsonify({'success': False, 'message': 'Device not found'}), 404
    
    # Similar to connect, this would require coordination with Mininet
    return jsonify({
        'success': False,
        'message': 'Device disconnection must be performed via Mininet CLI'
    }), 501

@app.route('/blacklist')
@login_required
def blacklist():
    """Blacklist management page"""
    blacklist_data = load_blacklist()
    return render_template('blacklist.html', blacklist_data=blacklist_data, devices=list(DEVICE_IPS.keys()))

@app.route('/blacklist/add', methods=['POST'])
@login_required
def add_blacklist_rule():
    """Add a blacklist rule"""
    device = request.form.get('device')
    rule_type = request.form.get('type')
    value = request.form.get('value')
    
    if not all([device, rule_type, value]):
        flash('All fields are required', 'error')
        return redirect(url_for('blacklist'))
    
    try:
        result = subprocess.run(
            ['python3', '/usr/local/bin/manage_blacklist.py', 'add', device, rule_type, value],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode == 0:
            flash(f'Successfully blocked {rule_type} "{value}" for {device}', 'success')
        else:
            flash(f'Error: {result.stderr}', 'error')
    except Exception as e:
        flash(f'Error adding rule: {str(e)}', 'error')
    
    return redirect(url_for('blacklist'))

@app.route('/blacklist/remove', methods=['POST'])
@login_required
def remove_blacklist_rule():
    """Remove a blacklist rule"""
    device = request.form.get('device')
    rule_type = request.form.get('type')
    value = request.form.get('value')
    
    if not all([device, rule_type, value]):
        return jsonify({'success': False, 'message': 'Missing parameters'}), 400
    
    try:
        result = subprocess.run(
            ['python3', '/usr/local/bin/manage_blacklist.py', 'remove', device, rule_type, value],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode == 0:
            return jsonify({'success': True, 'message': f'Removed {rule_type} "{value}" for {device}'})
        else:
            return jsonify({'success': False, 'message': result.stderr}), 500
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/logs')
@login_required
def logs():
    """Logs viewer page"""
    log_type = request.args.get('type', 'all')
    limit = int(request.args.get('limit', 100))
    
    log_data = get_router_logs(log_type, limit)
    
    return render_template('logs.html', logs=log_data, log_type=log_type)

@app.route('/api/status')
@login_required
def api_status():
    """API endpoint for getting network status"""
    blacklist_data = load_blacklist()
    
    devices = []
    for device_name in DEVICE_IPS.keys():
        status = get_device_status(device_name)
        device_info = blacklist_data.get(device_name, {})
        devices.append({
            'name': device_name,
            'ip': DEVICE_IPS[device_name],
            'mac': DEVICE_MACS[device_name],
            'status': status,
            'blocked_domains': len(device_info.get('block_domains', [])),
            'blocked_ips': len(device_info.get('block_ips', []))
        })
    
    return jsonify({
        'timestamp': datetime.now().isoformat(),
        'devices': devices
    })

if __name__ == '__main__':
    # Run on all interfaces, port 8080
    app.run(host='0.0.0.0', port=8080, debug=False)
