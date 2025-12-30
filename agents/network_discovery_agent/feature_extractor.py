import math
from scapy.all import *
from scapy.layers.inet import TCP, UDP, IP, ICMP, BOOTP
from scapy.layers.dns import DNS
from scapy.layers.l2 import Ether, ARP
import numpy as np

class PacketFeatureExtractor:
    def __init__(self):
        self.eth_type_map = {}  # Dynamically learned or static? Keeping simple for now.
        
        # Mappings from IoTDevIDv2
        self.IP_flags = {'0': 1, '<Flag 0 ()>': 2, '<Flag 2 (DF)>': 3, '<Flag 1 (MF)>': 4}
        self.TCP_flags = {'0': 1, '<Flag 2 (S)>': 2, '<Flag 18 (SA)>': 3, '<Flag 16 (A)>': 4, '<Flag 24 (PA)>': 5, '<Flag 25 (FPA)>': 6, '<Flag 17 (FA)>': 7, '<Flag 4 (R)>': 8, '<Flag 20 (RA)>': 9, '<Flag 194 (SEC)>': 10, '<Flag 1 (F)>': 11, '<Flag 152 (PAC)>': 12, '<Flag 144 (AC)>': 13,'<Flag 82 (SAE)>':14,'<Flag 49 (FAU)>':15}
        self.BOOTP_flags = {'0': 1, '<Flag 0 ()>': 2, '<Flag 32768 (B)>': 3, 0: 1}
        self.Protocol = {'EAPOL': 1, 'DHCP': 2, 'DNS': 3, 'TCP': 4, 'HTTP': 5, 'ICMP': 6, 'MDNS': 7, 'IGMPv3': 8, 'SSDP': 9, 'NTP': 10, 'HTTP/XML': 11, 'UDP': 12, 'SSLv2': 13, 'TLSv1': 14, 'ADwin Config': 15, 'TLSv1.2': 16, 'ICMPv6': 17, 'HTTP/JSON': 18, 'XID': 19, 'TFTP': 20, 'NXP 802.15.4 SNIFFER': 21, 'IGMPv2': 22, 'A21': 23, 'STUN': 24, 'Gearman': 25, '? KNXnet/IP': 26, 'UDPENCAP': 27, 'ESP': 28, 'SSL': 29, 'NBNS': 30, 'SIP': 31, 'BROWSER': 32, 'SABP': 33, 'ISAKMP': 34, 'CLASSIC-STUN': 35, 'Omni-Path': 36, 'XMPP/XML': 37, 'ULP': 38, 'TFP over TCP': 39, 'AX4000': 40, 'MIH': 41, 'DHCPv6': 42, 'TDLS': 43, 'RTMP': 44, 'TCPCL': 45, 'IPA': 46, 'GQUIC': 47, '0x86dd': 48, 'DB-LSP-DISC': 49, 'SSLv3': 50, 'LLMNR': 51, 'FB_ZERO': 52, 'OCSP': 53, 'IPv4': 54, 'STP': 55, 'SSH': 56, 'TLSv1.1': 57, 'KINK': 58, 'MANOLITO': 59, 'PKTC': 60, 'TELNET': 61, 'RTSP': 62, 'HCrt': 63, 'MPTCP': 64, 'S101': 65, 'IRC': 66, 'AJP13': 67, 'PMPROXY': 68, 'PNIO': 69, 'AMS': 70, 'ECATF': 71, 'LLC': 72, 'TZSP': 73,'RSIP':74,'SSHv2':75,'DIAMETER':76,'BFD Control':77,'ASAP':78,'DISTCC':79 ,'DISTCC ':79,'LISP':80,'WOW':81,'DTLSv1.0':82,'SNMP':83,'SMB2':84,'SMB':85,'NBSS':86,'UDT':87,'HiQnet':88,'POWERLINK/UDP':89,'RTP':90,'WebSocket':91,'NAT-PMP':92,'RTCP':93,'Syslog':94,'Portmap':95,'OpenVPN':96,'BJNP':97,'RIPv1':98,'MAC-Telnet':99,'ECHO':100,'ASF':101,'DAYTIME':102,'SRVLOC':103,'KRB4':104,'CAPWAP-Control':105,'XDMCP':106,'Chargen':107,'RADIUS':108,'L2TP':109,'DCERPC':110,'KPASSWD':111,'H264':112,'FTP':113,'FTP-DATA':114,'ENIP':115,'RIPv2':116,'ICP':117,"BACnet-APDU":118,"IAX2":119,"RX":120,"HTTP2":121,"SIP/SDP":122,"TIME":123,"Elasticsearch":124,"RSL":125,"TPCP":126,"IPv6": 127}

    def shannon(self, data):
        if not data:
            return 0
        entropy = 0
        for x in range(256):
            p_x = float(data.count(x))/len(data)
            if p_x > 0:
                entropy += - p_x*math.log(p_x, 2)
        return entropy

    def port_class(self, port):
        if 0 <= port <= 1023:
            return 1
        elif 1024 <= port <= 49151:
            return 2
        elif 49152 <= port <= 65535:
            return 3
        else:
            return 0

    def port_1023(self, port):
        if 0 <= port <= 1023:
            return port
        else:
            return 2 # As per original logic, though 2 is also a valid port. Keeping for fidelity.

    def extract(self, packet):
        """
        Extracts 112 features from a single Scapy packet.
        Returns a list of values.
        """
        # Initialize default values for all 112 features
        # We will build them up variable by variable to match the original list order
        
        # 1. Packet Basics
        try:
            pck_size = len(packet)
        except:
            pck_size = 0
            
        Ether_type = packet[Ether].type if Ether in packet else 0
        
        # LLC (Not commonly parsed by default Scapy config without specific layers, using 0 default)
        LLC_dsap = 0
        LLC_ssap = 0
        LLC_ctrl = 0
        
        # EAPOL
        EAPOL_version = 0
        EAPOL_type = 0
        EAPOL_len = 0
        
        # IP
        IP_version = 0
        IP_ihl = 0
        IP_tos = 0
        IP_len = 0
        IP_flags_val = 0
        IP_Z = 0
        IP_MF = 0
        IP_id = 0
        IP_chksum = 0
        IP_DF = 0
        IP_frag = 0
        IP_ttl = 0
        IP_proto = 0
        IP_options = 0
        IP_add_count = 0 
        
        if IP in packet:
            ip = packet[IP]
            IP_version = ip.version
            IP_ihl = ip.ihl
            IP_tos = ip.tos
            IP_len = ip.len
            IP_flags_str = str(ip.flags)
            IP_flags_val = self.IP_flags.get(IP_flags_str, 0)
            IP_Z = 0 # Scapy doesn't easily expose Z bit directly usually 0
            IP_MF = 1 if 'MF' in IP_flags_str else 0
            IP_id = ip.id
            IP_chksum = ip.chksum
            IP_DF = 1 if 'DF' in IP_flags_str else 0
            IP_frag = ip.frag
            IP_ttl = ip.ttl
            IP_proto = ip.proto
            IP_options = len(ip.options) if ip.options else 0
            # IP_add_count logic in original seems complex or specific to pcap lib, using 0 or 1
            IP_add_count = 1 

        # ICMP
        ICMP_type = 0
        ICMP_code = 0
        ICMP_chksum = 0
        ICMP_id = 0
        ICMP_seq = 0
        ICMP_ts_ori = 0
        ICMP_ts_rx = 0
        ICMP_ts_tx = 0
        ICMP_ptr = 0
        ICMP_reserved = 0
        ICMP_length = 0
        ICMP_nexthopmtu = 0
        ICMP_unused = 0
        
        if ICMP in packet:
            icmp = packet[ICMP]
            ICMP_type = icmp.type
            ICMP_code = icmp.code
            ICMP_chksum = icmp.chksum
            ICMP_id = icmp.id if hasattr(icmp, 'id') else 0
            ICMP_seq = icmp.seq if hasattr(icmp, 'seq') else 0
            if ICMP_type in [13, 14]: # Timestamp
                 ICMP_ts_ori = icmp.ts_ori if hasattr(icmp, 'ts_ori') else 0
                 ICMP_ts_rx = icmp.ts_rx if hasattr(icmp, 'ts_rx') else 0
                 ICMP_ts_tx = icmp.ts_tx if hasattr(icmp, 'ts_tx') else 0
            if ICMP_type == 12: # Param problem
                ICMP_ptr = icmp.ptr if hasattr(icmp, 'ptr') else 0
            
        # TCP
        TCP_seq = 0
        TCP_ack = 0
        TCP_dataofs = 0
        TCP_reserved = 0
        TCP_flags_val = 0
        TCP_FIN = 0
        TCP_SYN = 0
        TCP_RST = 0
        TCP_PSH = 0
        TCP_ACK = 0
        TCP_URG = 0
        TCP_ECE = 0
        TCP_CWR = 0
        TCP_window = 0
        TCP_chksum = 0
        TCP_urgptr = 0
        TCP_options = 0
        TCP_sport = 0
        TCP_dport = 0
        
        if TCP in packet:
            tcp = packet[TCP]
            TCP_seq = tcp.seq
            TCP_ack = tcp.ack
            TCP_dataofs = tcp.dataofs
            TCP_reserved = tcp.reserved
            TCP_flags_str = str(tcp.flags)
            TCP_flags_val = self.TCP_flags.get(TCP_flags_str, 0)
            
            # Flags parsing
            F_val = int(tcp.flags) # Scapy flags are castable to int
            TCP_FIN = 1 if F_val & 0x01 else 0
            TCP_SYN = 1 if F_val & 0x02 else 0
            TCP_RST = 1 if F_val & 0x04 else 0
            TCP_PSH = 1 if F_val & 0x08 else 0
            TCP_ACK = 1 if F_val & 0x10 else 0
            TCP_URG = 1 if F_val & 0x20 else 0
            TCP_ECE = 1 if F_val & 0x40 else 0
            TCP_CWR = 1 if F_val & 0x80 else 0
            
            TCP_window = tcp.window
            TCP_chksum = tcp.chksum
            TCP_urgptr = tcp.urgptr
            TCP_options = len(tcp.options) if tcp.options else 0
            TCP_sport = tcp.sport
            TCP_dport = tcp.dport

        # UDP
        UDP_len = 0
        UDP_chksum = 0
        UDP_sport = 0
        UDP_dport = 0
        
        if UDP in packet:
            udp = packet[UDP]
            UDP_len = udp.len
            UDP_chksum = udp.chksum
            UDP_sport = udp.sport
            UDP_dport = udp.dport

        # DHCP / BOOTP
        DHCP_options = 0
        BOOTP_op = 0
        BOOTP_htype = 0
        BOOTP_hlen = 0
        BOOTP_hops = 0
        BOOTP_xid = 0
        BOOTP_secs = 0
        BOOTP_flags_val = 0
        BOOTP_sname = 0
        BOOTP_file = 0
        BOOTP_options = 0
        
        if BOOTP in packet:
            bootp = packet[BOOTP]
            BOOTP_op = bootp.op
            BOOTP_htype = bootp.htype
            BOOTP_hlen = bootp.hlen
            BOOTP_hops = bootp.hops
            BOOTP_xid = bootp.xid
            BOOTP_secs = bootp.secs
            BOOTP_flags_str = str(bootp.flags)
            BOOTP_flags_val = self.BOOTP_flags.get(BOOTP_flags_str, 0)
            # sname and file are bytes, converting to simple boolean or len
            BOOTP_sname = 1 if bootp.sname else 0       
            BOOTP_file = 1 if bootp.file else 0
            BOOTP_options = len(bootp.options) if hasattr(bootp, 'options') else 0
            
            # DHCP options usually inside BOOTP options
            # Simplified check
            DHCP_options = BOOTP_options

        # DNS
        DNS_length = 0
        DNS_id = 0
        DNS_qr = 0
        DNS_opcode = 0
        DNS_aa = 0
        DNS_tc = 0
        DNS_rd = 0
        DNS_ra = 0
        DNS_z = 0
        DNS_ad = 0
        DNS_cd = 0
        DNS_rcode = 0
        DNS_qdcount = 0
        DNS_ancount = 0
        DNS_nscount = 0
        DNS_arcount = 0
        
        if DNS in packet:
            dns = packet[DNS]
            DNS_length = len(dns)
            DNS_id = dns.id
            DNS_qr = dns.qr
            DNS_opcode = dns.opcode
            DNS_aa = dns.aa
            DNS_tc = dns.tc
            DNS_rd = dns.rd
            DNS_ra = dns.ra
            DNS_z = dns.z
            DNS_ad = dns.ad
            DNS_cd = dns.cd
            DNS_rcode = dns.rcode
            DNS_qdcount = dns.qdcount
            DNS_ancount = dns.ancount
            DNS_nscount = dns.nscount
            DNS_arcount = dns.arcount

        # Derived Port Features
        sport_class = self.port_class(TCP_sport + UDP_sport)
        dport_class = self.port_class(TCP_dport + UDP_dport)
        sport23 = self.port_1023(TCP_sport + UDP_sport)
        dport23 = self.port_1023(TCP_dport + UDP_dport)
        sport_bare = TCP_sport + UDP_sport
        dport_bare = TCP_dport + UDP_dport

        # Payload & Entropy
        pdata = []
        if TCP in packet:
            pdata = bytes(packet[TCP].payload)
        elif UDP in packet:
            pdata = bytes(packet[UDP].payload)
        elif ICMP in packet:
            pdata = bytes(packet[ICMP].payload)
        elif 'Raw' in packet:
            pdata = bytes(packet['Raw'].load)
            
        entropy = self.shannon(list(pdata))
        payload_bytes = len(pdata)

        # Protocol Identification
        # Since tshark isn't running on live single packets easily, we map protocols based on layers/ports
        # This is a simplification. For full accuracy, we'd need a deep packet inspection library or port map.
        # Fallback: Map known ports to Protocol ID from self.Protocol
        
        proto_id = 0
        # Check standard ports
        common_ports = {
            67: 'DHCP', 68: 'DHCP', 53: 'DNS', 80: 'HTTP', 443: 'TLSv1.2', 
            123: 'NTP', 1900: 'SSDP', 5353: 'MDNS', 1883: 'MQTT'
        }
        
        # Try to infer protocol from layers
        if packet.haslayer(DNS):
            proto_id = self.Protocol.get('DNS', 0)
        elif packet.haslayer(BOOTP):
            proto_id = self.Protocol.get('DHCP', 0)
        elif TCP in packet:
            # Check ports
            p_name = common_ports.get(TCP_dport) or common_ports.get(TCP_sport)
            if p_name:
                proto_id = self.Protocol.get(p_name, 0)
            else:
                 proto_id = self.Protocol.get('TCP', 0)
        elif UDP in packet:
            p_name = common_ports.get(UDP_dport) or common_ports.get(UDP_sport)
            if p_name:
                proto_id = self.Protocol.get(p_name, 0)
            else:
                proto_id = self.Protocol.get('UDP', 0)
        elif ICMP in packet:
             proto_id = self.Protocol.get('ICMP', 0)
        elif IPv6 in packet: # Scapy has IPv6 layer
             proto_id = self.Protocol.get('IPv6', 0)
             
        # Feature Vector
        feature_vector = [
            pck_size, Ether_type, LLC_dsap, LLC_ssap, LLC_ctrl,
            EAPOL_version, EAPOL_type, EAPOL_len,
            IP_version, IP_ihl, IP_tos, IP_len, IP_flags_val, IP_Z, IP_MF, IP_id, IP_chksum, IP_DF, IP_frag, IP_ttl, IP_proto, IP_options, IP_add_count,
            ICMP_type, ICMP_code, ICMP_chksum, ICMP_id, ICMP_seq, ICMP_ts_ori, ICMP_ts_rx, ICMP_ts_tx, ICMP_ptr, ICMP_reserved, ICMP_length, ICMP_nexthopmtu, ICMP_unused,
            TCP_seq, TCP_ack, TCP_dataofs, TCP_reserved, TCP_flags_val, TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK, TCP_URG, TCP_ECE, TCP_CWR, TCP_window, TCP_chksum, TCP_urgptr, TCP_options,
            UDP_len, UDP_chksum,
            DHCP_options, BOOTP_op, BOOTP_htype, BOOTP_hlen, BOOTP_hops, BOOTP_xid, BOOTP_secs, BOOTP_flags_val, BOOTP_sname, BOOTP_file, BOOTP_options,
            DNS_length, DNS_id, DNS_qr, DNS_opcode, DNS_aa, DNS_tc, DNS_rd, DNS_ra, DNS_z, DNS_ad, DNS_cd, DNS_rcode, DNS_qdcount, DNS_ancount, DNS_nscount, DNS_arcount,
            sport_class, dport_class, sport23, dport23, sport_bare, dport_bare, TCP_sport, TCP_dport, UDP_sport, UDP_dport,
            payload_bytes, entropy, proto_id
        ]
        
        return feature_vector
