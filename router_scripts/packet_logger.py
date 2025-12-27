#!/usr/bin/env python3
"""
Packet logger for the router container.
Logs DHCP and ARP packets to track device onboarding.
"""

from scapy.all import sniff, ARP, DHCP
from datetime import datetime
import os

LOG_FILE = "/var/log/onboarding.log"

def log_message(message):
    """Write a log message to the onboarding log file."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a") as f:
        f.write(f"[{timestamp}] {message}\n")
    print(f"[{timestamp}] {message}")

def packet_callback(packet):
    """Process captured packets and log relevant information."""
    try:
        # Log ARP packets
        if packet.haslayer(ARP):
            arp = packet[ARP]
            if arp.op == 1:  # ARP request
                log_message(f"ARP Request: MAC={arp.hwsrc}, IP={arp.psrc}, Requesting={arp.pdst}")
            elif arp.op == 2:  # ARP reply
                log_message(f"ARP Reply: MAC={arp.hwsrc}, IP={arp.psrc}")
        
        # Log DHCP packets
        if packet.haslayer(DHCP):
            dhcp_options = packet[DHCP].options
            mac_addr = packet.src if hasattr(packet, 'src') else "Unknown"
            
            for option in dhcp_options:
                if isinstance(option, tuple) and option[0] == 'message-type':
                    msg_type = option[1]
                    msg_types = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 
                                5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
                    msg_name = msg_types.get(msg_type, "UNKNOWN")
                    
                    hostname = "Unknown"
                    for opt in dhcp_options:
                        if isinstance(opt, tuple) and opt[0] == 'hostname':
                            hostname = opt[1].decode() if isinstance(opt[1], bytes) else opt[1]
                    
                    log_message(f"DHCP {msg_name}: MAC={mac_addr}, Hostname={hostname}")
    except Exception as e:
        log_message(f"Error processing packet: {str(e)}")

def main():
    """Main function to start packet sniffing."""
    log_message("Packet logger started - monitoring ARP and DHCP packets")
    
    # Start sniffing on eth0
    # Filter for ARP and DHCP (DHCP uses ports 67 and 68)
    sniff(iface="eth0", filter="arp or (udp and (port 67 or port 68))", 
          prn=packet_callback, store=0)

if __name__ == "__main__":
    main()
