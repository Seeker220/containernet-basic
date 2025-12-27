#!/usr/bin/env python3
"""
Packet logger for the router container.
Logs DHCP and ARP packets to track device onboarding.
"""

from scapy.all import sniff, ARP, DHCP, IP, TCP, UDP, ICMP
from datetime import datetime
import os

ONBOARDING_LOG_FILE = "/var/log/onboarding.log"
TRAFFIC_LOG_FILE = "/var/log/traffic.log"

def log_onboarding(message):
    """Write a log message to the onboarding log file."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(ONBOARDING_LOG_FILE, "a") as f:
        f.write(f"[{timestamp}] {message}\n")
    print(f"[ONBOARDING] [{timestamp}] {message}")

def log_traffic(message):
    """Write a log message to the traffic log file."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(TRAFFIC_LOG_FILE, "a") as f:
        f.write(f"[{timestamp}] {message}\n")
    # Uncomment to see traffic in docker logs, keeping silent on stdout for now to avoid noise
    # print(f"[TRAFFIC] [{timestamp}] {message}")

def packet_callback(packet):
    """Process captured packets and log relevant information."""
    try:
        # --- Onboarding Logs (ARP & DHCP) ---
        if packet.haslayer(ARP):
            arp = packet[ARP]
            if arp.op == 1:  # ARP request
                log_onboarding(f"ARP Request: MAC={arp.hwsrc}, IP={arp.psrc}, Requesting={arp.pdst}")
            elif arp.op == 2:  # ARP reply
                log_onboarding(f"ARP Reply: MAC={arp.hwsrc}, IP={arp.psrc}")
        
        elif packet.haslayer(DHCP):
            dhcp_options = packet[DHCP].options
            mac_addr = packet.src if hasattr(packet, 'src') else "Unknown"
            msg_name = "UNKNOWN"
            hostname = "Unknown"
            
            for option in dhcp_options:
                if isinstance(option, tuple) and option[0] == 'message-type':
                    msg_types = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 
                                5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
                    msg_name = msg_types.get(option[1], "UNKNOWN")
                if isinstance(option, tuple) and option[0] == 'hostname':
                     hostname = option[1].decode() if isinstance(option[1], bytes) else option[1]
            
            log_onboarding(f"DHCP {msg_name}: MAC={mac_addr}, Hostname={hostname}")

        # --- Traffic Logs (IP Metadata) ---
        if packet.haslayer(IP):
            ip = packet[IP]
            src = ip.src
            dst = ip.dst
            length = len(packet)
            proto_name = "IP"
            details = ""

            if packet.haslayer(TCP):
                proto_name = "TCP"
                tcp = packet[TCP]
                details = f"Sport={tcp.sport} Dport={tcp.dport} Flags={tcp.flags}"
            elif packet.haslayer(UDP):
                proto_name = "UDP"
                udp = packet[UDP]
                # Filter out DHCP from traffic log (already in onboarding)
                if udp.sport in [67, 68] or udp.dport in [67, 68]:
                    return
                details = f"Sport={udp.sport} Dport={udp.dport}"
            elif packet.haslayer(ICMP):
                proto_name = "ICMP"
                icmp = packet[ICMP]
                details = f"Type={icmp.type} Code={icmp.code}"

            log_traffic(f"{proto_name} Pkt: {src} -> {dst} | Size={length} bytes | {details}")

    except Exception as e:
        print(f"Error processing packet: {str(e)}")

def main():
    """Main function to start packet sniffing."""
    print("Packet logger started - monitoring ARP, DHCP, and IP traffic")
    
    # Ensure log files exist
    for log_file in [ONBOARDING_LOG_FILE, TRAFFIC_LOG_FILE]:
        if not os.path.exists(log_file):
            open(log_file, 'a').close()

    # Start sniffing on router-eth0 (data plane interface)
    # Filter: ARP or IP
    sniff(iface="router-eth0", filter="arp or ip", 
          prn=packet_callback, store=0)

if __name__ == "__main__":
    main()
