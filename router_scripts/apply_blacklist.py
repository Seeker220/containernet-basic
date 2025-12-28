#!/usr/bin/env python3
import json
import subprocess
import time
import os

BLACKLIST_FILE = "/usr/local/bin/blacklist.json"
LEASES_FILE = "/var/lib/misc/dnsmasq.leases"

def run_cmd(cmd):
    subprocess.run(cmd, shell=True, check=False)  # Don't crash on iptables duplicate errors

def load_blacklist():
    with open(BLACKLIST_FILE, 'r') as f:
        return json.load(f)

def get_ip_from_mac(target_mac):
    """Find IP address for a MAC from dnsmasq leases."""
    if not os.path.exists(LEASES_FILE):
        return None
    with open(LEASES_FILE, 'r') as f:
        for line in f:
            parts = line.split()
            # Lease file format: timestamp mac ip hostname client-id
            if len(parts) >= 3 and parts[1] == target_mac:
                return parts[2]
    return None

def apply_rules():
    print("Applying Blacklist Rules...")
    data = load_blacklist()

    # Create custom chain if not exists
    run_cmd("iptables -N BLACKLIST 2>/dev/null")
    # clear chain
    run_cmd("iptables -F BLACKLIST")
    # Ensure chain is used in FORWARD
    run_cmd("iptables -C FORWARD -j BLACKLIST 2>/dev/null || iptables -I FORWARD -j BLACKLIST")
    
    # OPTIMIZATION: Fast Path for Established Connections (With Logging)
    # BUT: Exclude WAN→LAN (eth0→router-eth0) - the Proxy handles that, not the kernel
    # 1. Log fast-path hits (limited to avoid spam)
    run_cmd("iptables -C FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -m limit --limit 1/sec -j LOG --log-prefix '[FAST-PATH] ' 2>/dev/null || iptables -I FORWARD 1 -m conntrack --ctstate ESTABLISHED,RELATED -m limit --limit 1/sec -j LOG --log-prefix '[FAST-PATH] '")
    
    # 2. Accept fast-path hits (but NOT for eth0→router-eth0, which is WAN→LAN)
    run_cmd("iptables -C FORWARD ! -i eth0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -I FORWARD 2 ! -i eth0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")

    for device, config in data.items():
        mac = config.get("mac")
        blocked_ips = config.get("block_ips", [])
        
        if not mac or not blocked_ips:
            continue

        device_ip = get_ip_from_mac(mac)
        
        for blocked_ip in blocked_ips:
            print(f"Blocking {device} ({mac}) <-> {blocked_ip}")
            
            # 1. OUTGOING: From Device MAC -> Blocked IP
            # Log it
            run_cmd(f"iptables -A BLACKLIST -m mac --mac-source {mac} -d {blocked_ip} -j LOG --log-prefix '[IP-BLOCK-OUT-MAC] ' --log-level 4")
            # Drop it by MAC
            run_cmd(f"iptables -A BLACKLIST -m mac --mac-source {mac} -d {blocked_ip} -j DROP")
            
            # Redundancy: Block by Source IP if known
            if device_ip:
                 run_cmd(f"iptables -A BLACKLIST -s {device_ip} -d {blocked_ip} -j LOG --log-prefix '[IP-BLOCK-OUT-IP] ' --log-level 4")
                 run_cmd(f"iptables -A BLACKLIST -s {device_ip} -d {blocked_ip} -j DROP")

            # 2. INCOMING: From Blocked IP -> Device IP
            if device_ip:
                # Log it
                run_cmd(f"iptables -A BLACKLIST -s {blocked_ip} -d {device_ip} -j LOG --log-prefix '[IP-BLOCK-IN] ' --log-level 4")
                # Drop it
                run_cmd(f"iptables -A BLACKLIST -s {blocked_ip} -d {device_ip} -j DROP")

import sys

def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--once":
        apply_rules()
        return

    while True:
        try:
            apply_rules()
        except Exception as e:
            print(f"Error applying rules: {e}")
        
        # Re-apply every 30 seconds to catch new DHCP leases or config changes
        time.sleep(30)

if __name__ == "__main__":
    main()
