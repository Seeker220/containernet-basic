#!/usr/bin/env python3
import time
import json
import logging
import os
import threading
from scapy.all import sniff, sendp, Ether, IP, ARP

# Config
BLACKLIST_FILE = "/usr/local/bin/blacklist.json"
LEASES_FILE = "/var/lib/misc/dnsmasq.leases"
BLACKLIST_LOG_FILE = "/var/log/blacklist_encounters.log"
ROUTER_INTERFACE = "router-eth0"
ROUTER_MAC = None  # Will be auto-detected

# Stateful Cache
FLOW_CACHE = {}  # Key: (src_mac, target_ip), Value: blocked (bool)
LAST_CONFIG_MTIME = 0

# Loop Prevention (Deduplication)
SENT_PACKETS = {} # Key: hash, Value: timestamp
CACHE_LOCK = threading.Lock()

# Logging
logging.basicConfig(
    filename='/var/log/transparent_proxy.log',
    level=logging.DEBUG,  # Changed to DEBUG for investigation
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# Also print to console for real-time debugging
console = logging.StreamHandler()
console.setLevel(logging.DEBUG)
logging.getLogger('').addHandler(console)

def log_encounter(message):
    """Log security encounters to the unified user-facing log."""
    try:
        with open(BLACKLIST_LOG_FILE, "a") as f:
            f.write(f"{message}\n")
    except Exception as e:
        logging.error(f"Failed to write to encounter log: {e}")

def get_router_mac(iface):
    try:
        with open(f"/sys/class/net/{iface}/address", "r") as f:
            return f.read().strip()
    except:
        return None

def check_config_update():
    """Smart Cache Invalidation: Clear cache if config file changes."""
    global LAST_CONFIG_MTIME, FLOW_CACHE
    try:
        current_mtime = os.stat(BLACKLIST_FILE).st_mtime
        if current_mtime != LAST_CONFIG_MTIME:
            LAST_CONFIG_MTIME = current_mtime
            FLOW_CACHE.clear()
            logging.info("Configuration changed. Flushed TCP/ARP Flow Cache.")
            return True
    except FileNotFoundError:
        pass
    return False

def load_blacklist():
    try:
        with open(BLACKLIST_FILE, 'r') as f:
            return json.load(f)
    except:
        return {}

def load_arp_table():
    """Load IP->MAC mapping from dnsmasq leases."""
    arp_table = {}
    try:
        if os.path.exists(LEASES_FILE):
            with open(LEASES_FILE, 'r') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 3:
                        # Lease: timestamp mac ip ...
                        mac = parts[1]
                        ip = parts[2]
                        arp_table[ip] = mac
    except Exception as e:
        logging.error(f"Failed to load leases: {e}")
    
    # Add Router itself
    if ROUTER_MAC:
        arp_table["10.0.0.1"] = ROUTER_MAC
        
    return arp_table

def find_device_rules(mac, data):
    for device, rules in data.items():
        if rules.get("mac") == mac:
            return device, rules
    return None, None

def cleanup_sent_cache():
    """Periodically clean up the sent packet deduplication cache."""
    while True:
        time.sleep(1)
        with CACHE_LOCK:
            now = time.time()
            to_remove = [k for k, v in SENT_PACKETS.items() if now - v > 1.0]
            for k in to_remove:
                del SENT_PACKETS[k]

def get_packet_hash(pkt):
    """Generate a robust hash based on invariant fields."""
    try:
        if pkt.haslayer(ARP):
            # ARP: op, hwsrc, hwdst, psrc, pdst
            arp = pkt[ARP]
            return hash((arp.op, arp.hwsrc, arp.hwdst, arp.psrc, arp.pdst))
        elif pkt.haslayer(IP):
            # IP: src, dst, proto, id (ID is usually unique enough for dedup)
            ip = pkt[IP]
            return hash((ip.src, ip.dst, ip.proto, ip.id))
        else:
            return hash(bytes(pkt)[:64])
    except:
        return hash(bytes(pkt))

def send_packet_safely(pkt):
    """Send packet and mark it to avoid self-sniffing loops."""
    pkt_hash = get_packet_hash(pkt)
    with CACHE_LOCK:
        SENT_PACKETS[pkt_hash] = time.time()
    
    # Debug: Log what we are sending
    # logging.info(f"FORWARDING: Hash={pkt_hash} Time={time.time()} Summary={pkt.summary()}")
    
    # Rebuild packet to ensure clean checksums/length
    clean_pkt = Ether(bytes(pkt))
    
    # Pad to 60 bytes (Ethernet min payload 46 + 14 Header = 60)
    if len(clean_pkt) < 60:
        pad_len = 60 - len(clean_pkt)
        clean_pkt = clean_pkt / (b"\x00" * pad_len)

    sendp(clean_pkt, iface=ROUTER_INTERFACE, verbose=False)

def handle_arp_request(pkt):
    """Synthetic ARP Responder: Reply if allowed, Drop if blocked."""
    arp = pkt[ARP]
    src_mac = arp.hwsrc
    target_ip = arp.pdst
    
    # 0. Optimization/Stealth Filters
    if target_ip == "10.0.0.1": return
    if target_ip == arp.psrc: return

    # 1. Lookup Target IP
    arp_table = load_arp_table()
    target_mac = arp_table.get(target_ip)
    
    if not target_mac:
        return 

    # 2. Check Security Policy
    check_config_update()
    blacklist = load_blacklist()
    device_name, rules = find_device_rules(src_mac, blacklist)
    
    if rules and target_ip in rules.get("block_ips", []):
        msg = f"[LAN-BLOCK] ARP Request from {device_name or src_mac} to {target_ip} ignored (Stealth)"
        logging.info(msg)
        log_encounter(msg)
        return # DROP (Stealth)
    
    # 3. Security Check Passed: Synthesize Reply (VIRTUAL ARP - Stealth)
    # We reply with the REAL device MAC from dnsmasq.leases.
    # OVS mod_dl_dst rewrites dst_MAC to Router MAC for interception.
    # This makes arp-scan show correct MACs = stealth.
    reply = Ether(dst=src_mac, src=target_mac) / \
            ARP(op=2, 
                hwsrc=target_mac, psrc=target_ip, 
                hwdst=src_mac, pdst=arp.psrc)
                
    logging.info(f"ARP SYNTHETIC REPLY: {target_ip} is at {target_mac} (to {src_mac}) [STEALTH]")
    send_packet_safely(reply)


def packet_handler(pkt):
    global ROUTER_MAC, FLOW_CACHE
    
    if not pkt.haslayer(Ether):
        return

    src_mac = pkt[Ether].src
    dst_mac = pkt[Ether].dst
    
    # 0. Loop Prevention
    pkt_hash = get_packet_hash(pkt)
    with CACHE_LOCK:
        if pkt_hash in SENT_PACKETS:
            return

    # 1. WAN Traffic Monitor (Passive)
    # Traffic TO the Router (Gateway) implies WAN access (or Router access)
    if dst_mac == ROUTER_MAC and pkt.haslayer(IP):
        target_ip = pkt[IP].dst
        # Ignoring internal router traffic
        if target_ip == "10.0.0.1": return
        
        # Check WAN Rules
        check_config_update()
        blacklist = load_blacklist()
        device_name, rules = find_device_rules(src_mac, blacklist)
        
        # Debug: Trace WAN packet
        # logging.info(f"WAN CHECK: {src_mac} -> {target_ip} Device={device_name} Rules={rules is not None}")
        
        # If rules and target_ip in rules.get("block_ips", []):
             # Detected traffic that WILL be dropped by IPTables
        #     msg = f"[WAN-BLOCK] {device_name or src_mac} tried to access {target_ip}"
        #     logging.info(msg)
        #     log_encounter(msg)
        
        # Decide who handles the packet:
        # 1. LAN->WAN (e.g. 8.8.8.8): Kernel MUST handle for NAT/Masquerade.
        # 2. WAN->LAN (e.g. 10.0.0.40): Kernel fails (Hairpin drop). Proxy MUST forward.
        if target_ip.startswith("10.0.0.") and target_ip != "10.0.0.1":
            pass # Fall through to Forwarding Logic
        else:
            return # Let Kernel Handle LAN->WAN (NAT)

    # 2. Ignore Forwarded Router Traffic
    if src_mac == ROUTER_MAC:
        return

    # 3. LAN Traffic (Active Interception)
    if pkt.haslayer(ARP):
        if pkt[ARP].op == 1: 
            handle_arp_request(pkt)
            return
        else:
            send_packet_safely(pkt)
            return

    # 4. LAN IP Traffic (Stateful)
    if pkt.haslayer(IP):
        src_ip = pkt[IP].src
        target_ip = pkt[IP].dst
        
        # DEBUG: Log what we're processing
        is_wan_reply = not src_ip.startswith("10.0.0.")
        is_lan_dst = target_ip.startswith("10.0.0.")
        logging.debug(f"  → LAN-IP: {src_ip}→{target_ip} WAN_reply={is_wan_reply} LAN_dst={is_lan_dst}")
        
        # WAN reply handling: Previously, proxy would forward these causing duplicates
        # because kernel ALSO forwards. Now we SKIP and let kernel be the sole forwarder.
        if is_wan_reply:
            if is_lan_dst:
                logging.debug(f"    → SKIP (WAN→LAN) Kernel handles forwarding")
            else:
                logging.debug(f"    → SKIP (WAN→non-LAN)")
            return
        
        # Smart Cache Check
        check_config_update()
        cache_key = (src_mac, target_ip)
        
        if cache_key in FLOW_CACHE:
            if FLOW_CACHE[cache_key]:
                 logging.debug(f"    → BLOCKED (cached)")
                 return # BLOCK (Cached)
            else:
                 # Cached ALLOW - must still rewrite MACs for LAN forwarding
                 arp_table = load_arp_table()
                 real_dst_mac = arp_table.get(target_ip)
                 if real_dst_mac:
                     pkt[Ether].dst = real_dst_mac
                     pkt[Ether].src = ROUTER_MAC
                 logging.debug(f"    → FORWARD (cached) dst_mac={real_dst_mac}")
                 send_packet_safely(pkt)
                 return
        
        # Cache Miss
        blacklist = load_blacklist()
        device_name, rules = find_device_rules(src_mac, blacklist)
        blocked = False
        if rules and target_ip in rules.get("block_ips", []):
            blocked = True
            
        FLOW_CACHE[cache_key] = blocked
        if blocked:
            msg = f"[LAN-BLOCK] {device_name or src_mac} -> {target_ip} blocked"
            logging.info(msg)
            log_encounter(msg)
            return # DROP
        else:
            # LAN-to-LAN forwarding: OVS rewrote dst_MAC to Router MAC for interception
            # We must rewrite it back to the real device MAC before forwarding
            arp_table = load_arp_table()
            real_dst_mac = arp_table.get(target_ip)
            if real_dst_mac:
                pkt[Ether].dst = real_dst_mac
                pkt[Ether].src = ROUTER_MAC  # Source should be router for proper switch learning
                logging.debug(f"    → FORWARD (LAN→LAN) dst_mac={real_dst_mac}")
            else:
                logging.warning(f"    → FORWARD (LAN→LAN) Unknown MAC for {target_ip}")
            send_packet_safely(pkt)

def main():
    global ROUTER_MAC
    # Wait for interface
    time.sleep(2)
    ROUTER_MAC = get_router_mac(ROUTER_INTERFACE)
    logging.info(f"Smart Stateful Proxy Started. Router MAC: {ROUTER_MAC}")
    
    # Start cleanup thread
    t = threading.Thread(target=cleanup_sent_cache, daemon=True)
    t.start()
    
    # Initialize timestamp
    check_config_update()
    
    # BPF Filter to only capture packets destined to us (or broadcast)
    # This ignores packets WE send (src=us) and packets Kernel sends (src=us)
    # reducing load by ~66% and preventing buffer overflows
    bpf_filter = f"ether dst {ROUTER_MAC} or ether broadcast"
    logging.info(f"Sniffing with BPF Filter: {bpf_filter}")
    
    sniff(iface=ROUTER_INTERFACE, prn=packet_handler, filter=bpf_filter, store=0)

if __name__ == "__main__":
    main()
