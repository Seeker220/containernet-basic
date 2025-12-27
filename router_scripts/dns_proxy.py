#!/usr/bin/env python3
import socket
import json
import logging
from scapy.all import DNS, DNSQR, DNSRR, IP, UDP

# Config
BLACKLIST_FILE = "/usr/local/bin/blacklist.json"
BLACKLIST_LOG_FILE = "/var/log/blacklist_encounters.log"
LEASES_FILE = "/var/lib/misc/dnsmasq.leases"
LISTEN_IP = "10.0.0.1"
LISTEN_PORT = 53
UPSTREAM_DNS = "8.8.8.8"
UPSTREAM_PORT = 53

# Debug Logging (General operation)
logging.basicConfig(
    filename='/var/log/dns_proxy.log',
    level=logging.INFO,
    format='%(asctime)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

def log_encounter(message):
    """Log blacklist encounters to a separate file for user visibility."""
    with open(BLACKLIST_LOG_FILE, "a") as f:
        f.write(f"{message}\n")
    logging.info(f"ENCOUNTER: {message}")

def load_blacklist():
    try:
        with open(BLACKLIST_FILE, 'r') as f:
            return json.load(f)
    except Exception as e:
        logging.error(f"Failed to load blacklist: {e}")
        return {}

def get_mac_from_ip(ip):
    # Method 1: Check ARP table
    try:
        with open('/proc/net/arp', 'r') as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == ip:
                    return parts[3]
    except Exception:
        pass
        
    # Method 2: Check DNSMasq Leases (More reliable if ARP yielded nothing)
    try:
        with open(LEASES_FILE, 'r') as f:
            for line in f:
                parts = line.split()
                # Lease format: timestamp mac ip hostname client-id
                if len(parts) >= 3 and parts[2] == ip:
                    return parts[1]
    except Exception:
        pass
        
    return None

def find_device_rules(mac, data):
    for device, rules in data.items():
        if rules.get("mac") == mac:
            return device, rules
    return None, None

def handle_query(data, addr, sock):
    client_ip = addr[0]
    
    try:
        dns_req = DNS(data)
        if not dns_req.haslayer(DNSQR):
            return

        qname = dns_req[DNSQR].qname.decode('utf-8').rstrip('.')
        
        # Identify Device
        mac = get_mac_from_ip(client_ip)
        blacklist = load_blacklist()
        device_name, rules = find_device_rules(mac, blacklist)
        
        blocked = False
        if rules:
            for domain in rules.get("block_domains", []):
                if domain in qname:
                    blocked = True
                    break
        
        if blocked:
            msg = f"[DNS-BLOCK] {device_name} ({client_ip}/{mac}) tried to access {qname}"
            log_encounter(msg)
            
            # Create Blocked Response (NXDOMAIN - RCode 3)
            # This causes "Host not found" instead of resolving to 0.0.0.0 (which Linux pings as localhost)
            dns_resp = DNS(
                id=dns_req.id,
                qr=1, # Response
                aa=1, # Authoritative
                rd=dns_req.rd,
                ra=1,
                rcode=3, # NXDOMAIN
                qd=dns_req.qd
            )
            sock.sendto(bytes(dns_resp), addr)
        else:
            logging.info(f"ALLOWED: Domain {qname} for {client_ip} ({mac})")
            # Forward to Upstream
            proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            proxy_sock.sendto(data, (UPSTREAM_DNS, UPSTREAM_PORT))
            resp_data, _ = proxy_sock.recvfrom(4096)
            sock.sendto(resp_data, addr)
            proxy_sock.close()

    except Exception as e:
        logging.error(f"Error handling query: {e}")

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LISTEN_IP, LISTEN_PORT))
    logging.info(f"DNS Proxy started on {LISTEN_IP}:{LISTEN_PORT}")
    
    while True:
        data, addr = sock.recvfrom(4096)
        handle_query(data, addr, sock)

if __name__ == "__main__":
    main()
