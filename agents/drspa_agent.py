#!/usr/bin/env python3
"""
DRSPA - Device Risk Scoring & Protection Agent v2.1
Monitors traffic using METADATA-BASED detection (works with encrypted traffic).
Uses VMA-discovered ports from SQLite database.
Detects: Brute force, Port scanning, DDoS, Connection flooding.
"""

import subprocess
import re
import os
import sys
import json
import time
import threading
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Set
from collections import defaultdict

# Try to import SQLite database
try:
    from security_db import SecurityDB
    DB_AVAILABLE = True
except ImportError:
    DB_AVAILABLE = False
    print("[!] security_db not available")

# Try to import scapy for packet analysis
try:
    from scapy.all import sniff, IP, TCP, UDP, Raw, ICMP, ARP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] scapy not installed. Install with: pip3 install scapy")

# Agent version
VERSION = "2.1.0"

# Risk score weights
WEIGHT_CVE_CRITICAL = 40
WEIGHT_CVE_HIGH = 25
WEIGHT_CVE_MEDIUM = 15
WEIGHT_CVE_LOW = 5
WEIGHT_EXPLOIT_ATTEMPT = 30
WEIGHT_SUSPICIOUS_TRAFFIC = 10
WEIGHT_OPEN_PORTS = 5

# ============== RATE-BASED DETECTION THRESHOLDS ==============
# These work WITHOUT reading packet content (metadata only)

# Brute Force Detection (same source hitting same IP:port rapidly)
BRUTE_FORCE_THRESHOLD = 10          # connections per window
BRUTE_FORCE_WINDOW = 5              # seconds

# Port Scanning Detection (same source hitting many different ports)
PORT_SCAN_THRESHOLD = 15            # different ports per window
PORT_SCAN_WINDOW = 10               # seconds

# DDoS Detection (many sources hitting same target)
DDOS_CONN_THRESHOLD = 50            # connections per window from different sources
DDOS_BANDWIDTH_THRESHOLD = 1000000  # bytes per second (1 MB/s)
DDOS_WINDOW = 5                     # seconds

# Connection Flood (single source too many SYN packets)
SYN_FLOOD_THRESHOLD = 30            # SYN packets per window
SYN_FLOOD_WINDOW = 3                # seconds

# Authentication ports (brute force targets)
AUTH_PORTS = {
    21: "FTP",
    22: "SSH", 
    23: "Telnet",
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}

# Suspicious destination ports
SUSPICIOUS_PORTS = {
    4444: "Metasploit default",
    5555: "Android ADB",
    6666: "IRC backdoor",
    6667: "IRC backdoor", 
    31337: "Elite backdoor",
    12345: "NetBus",
    27374: "SubSeven",
    1337: "Common backdoor",
    8888: "Alternative HTTP/Backdoor",
    9999: "Alternative backdoor",
}

# Payload signatures for UNENCRYPTED protocols only (FTP, Telnet, HTTP)
UNENCRYPTED_PORTS = {21, 23, 80, 8080, 2121}
EXPLOIT_SIGNATURES = {
    # FTP (port 21, 2121) - UNENCRYPTED
    "site cpfr": ("ProFTPD mod_copy exploit", ["CVE-2015-3306"]),
    "site cpto": ("ProFTPD mod_copy exploit", ["CVE-2015-3306"]),
    "user anonymous": ("Anonymous FTP login", []),
    
    # Telnet (port 23) - UNENCRYPTED  
    "busybox": ("BusyBox command injection", ["CVE-2021-27171"]),
    "/bin/sh": ("Shell injection", []),
    "/bin/bash": ("Shell injection", []),
    "enable": ("Privilege escalation attempt", []),
    
    # HTTP (port 80, 8080) - UNENCRYPTED
    "../": ("Path traversal", []),
    "/etc/passwd": ("File disclosure", []),
    "union select": ("SQL injection", []),
    "' or '1'='1": ("SQL injection", []),
    "<script": ("XSS attempt", []),
    "cmd=": ("Command injection", []),
}


class DatabaseAdapter:
    """
    Database adapter for DRSPA using SQLite (security_db).
    Provides persistent storage for devices, traffic events, and exploit attempts.
    """
    
    def __init__(self):
        self.db = None
        self.connected = False
        
    def connect(self) -> bool:
        """Connect to SQLite database."""
        if not DB_AVAILABLE:
            print("[!] SecurityDB not available")
            return False
            
        try:
            self.db = SecurityDB()
            self.connected = True
            print(f"[*] Connected to SQLite database")
            return True
        except Exception as e:
            print(f"[!] Database connection failed: {e}")
            self.connected = False
            return False
    
    def disconnect(self):
        """Disconnect from database."""
        self.connected = False
            
    # ==================== Device Management ====================
    
    def register_device(self, device_id: str, device_info: Dict) -> bool:
        """Register a new device in the database."""
        if not self.connected:
            return False
        
        try:
            return self.db.register_device(
                device_id,
                device_info.get("name", device_id),
                device_info.get("ip"),
                device_info.get("mac"),
                device_info.get("device_type", "unknown")
            )
        except Exception as e:
            print(f"[!] Error registering device: {e}")
            return False
    
    def get_device(self, device_id: str) -> Optional[Dict]:
        """Get device information."""
        if not self.connected:
            return None
        
        try:
            device = self.db.get_device(device_id)
            if device:
                # Convert to format expected by DRSPA
                return {
                    "info": {
                        "name": device.get("name"),
                        "ip": device.get("ip"),
                        "mac": device.get("mac"),
                        "device_type": device.get("device_type"),
                        "open_ports": self.db.get_port_list(device_id),
                    },
                    "risk_score": device.get("risk_score", 0),
                    "risk_rating": device.get("risk_rating", "UNKNOWN"),
                    "cve_count": len(self.db.get_device_cves(device_id)),
                    "exploit_attempts": self.db.get_exploit_count(device_id),
                }
            return None
        except Exception as e:
            print(f"[!] Error getting device: {e}")
            return None
    
    def update_device_risk(self, device_id: str, risk_score: int, risk_rating: str, 
                          cve_count: int = 0, exploit_attempts: int = 0):
        """Update device risk score."""
        if not self.connected:
            return
        
        try:
            self.db.update_device_risk(device_id, risk_score, risk_rating)
        except Exception as e:
            print(f"[!] Error updating device risk: {e}")
    
    def get_all_devices(self) -> List[str]:
        """Get all registered device IDs."""
        if not self.connected:
            return []
        
        try:
            devices = self.db.get_all_devices()
            return [d["device_id"] for d in devices]
        except:
            return []
    
    def get_open_ports(self, device_id: str) -> List[Dict]:
        """Get open ports for a device."""
        if not self.connected:
            return []
        
        try:
            return self.db.get_open_ports(device_id)
        except:
            return []
    
    def get_port_list(self, device_id: str) -> List[int]:
        """Get just port numbers for a device."""
        if not self.connected:
            return []
        
        try:
            return self.db.get_port_list(device_id)
        except:
            return []
    
    # ==================== CVE Management ====================
    
    def get_device_cves(self, device_id: str) -> List[Dict]:
        """Get CVEs for a device."""
        if not self.connected:
            return []
        
        try:
            cves = self.db.get_device_cves(device_id)
            # Convert to format expected by risk scorer
            return [{
                "cve": {
                    "id": c.get("cve_id"),
                    "cvss": c.get("cvss_score", 0),
                    "description": c.get("description"),
                },
                "port": c.get("port"),
                "service": c.get("service_name"),
            } for c in cves]
        except:
            return []
    
    # ==================== Traffic & Exploit Logging ====================
    
    def log_exploit_attempt(self, device_id: str, exploit_data: Dict):
        """Log an exploit attempt against a device."""
        if not self.connected:
            return
        
        try:
            self.db.log_exploit_attempt(
                device_id,
                exploit_data.get("type", "UNKNOWN"),
                exploit_data.get("severity", "MEDIUM"),
                exploit_data.get("src_ip"),
                exploit_data.get("dst_ip"),
                exploit_data.get("dst_port"),
                exploit_data.get("service"),
                exploit_data.get("description", ""),
                exploit_data,
                exploit_data.get("related_cves", [])
            )
        except Exception as e:
            print(f"[!] Error logging exploit: {e}")
    
    def get_exploit_attempts(self, device_id: str, limit: int = 100) -> List[Dict]:
        """Get exploit attempts for a device."""
        if not self.connected:
            return []
        
        try:
            return self.db.get_exploit_attempts(device_id, limit)
        except:
            return []
    
    def log_suspicious_traffic(self, device_id: str, reason: str, details: Dict):
        """Log suspicious traffic."""
        if not self.connected:
            return
        
        try:
            self.db.log_traffic_event(
                device_id,
                "suspicious",
                details.get("src_ip"),
                details.get("dst_ip"),
                details.get("dst_port"),
                details.get("protocol", "TCP"),
                reason,
                details
            )
        except Exception as e:
            print(f"[!] Error logging suspicious traffic: {e}")
    
    # ==================== Statistics ====================
    
    def get_global_stats(self) -> Dict:
        """Get global statistics."""
        if not self.connected:
            return {}
        
        try:
            return self.db.get_global_stats()
        except Exception as e:
            print(f"[!] Error getting stats: {e}")
            return {}


class TrafficAnalyzer:
    """
    Analyzes network traffic using METADATA-BASED detection.
    Works with encrypted (HTTPS/SSH) traffic by analyzing:
    - Connection rates (brute force detection)
    - Port patterns (scanning detection)  
    - Volume/frequency (DDoS detection)
    - Only inspects payload for UNENCRYPTED protocols (FTP, Telnet, HTTP)
    """
    
    def __init__(self, db: DatabaseAdapter, interface: str = "eth0"):
        self.db = db
        self.interface = interface
        self.running = False
        self.packet_count = 0
        self.exploit_count = 0
        self.suspicious_count = 0
        self.alert_count = 0
        
        # VMA-discovered ports to monitor (IP -> set of open ports)
        self.monitored_targets: Dict[str, Set[int]] = defaultdict(set)
        
        # Rate tracking for detection
        # Format: {src_ip: {dst_ip:dst_port: [timestamps]}}
        self.connection_tracker: Dict[str, Dict[str, List[float]]] = defaultdict(lambda: defaultdict(list))
        
        # Port scan tracking: {src_ip: {dst_ip: set(ports_tried)}}
        self.port_scan_tracker: Dict[str, Dict[str, Set[int]]] = defaultdict(lambda: defaultdict(set))
        self.port_scan_times: Dict[str, float] = {}  # src_ip -> first scan time
        
        # DDoS tracking: {dst_ip:dst_port: {src_ips: set, timestamps: [], bytes: int}}
        self.ddos_tracker: Dict[str, Dict] = defaultdict(lambda: {
            "src_ips": set(),
            "timestamps": [],
            "bytes": 0,
            "last_reset": time.time()
        })
        
        # SYN flood tracking: {src_ip: [syn_timestamps]}
        self.syn_tracker: Dict[str, List[float]] = defaultdict(list)
        
        # Traffic statistics per device
        self.device_stats = defaultdict(lambda: {
            "packets_in": 0,
            "packets_out": 0,
            "bytes_in": 0,
            "bytes_out": 0,
            "connections": set(),
            "unique_sources": set(),
        })
        
        # IP to device mapping (filled from SQLite)
        self.ip_to_device: Dict[str, str] = {}
        
        # Alert deduplication (avoid spamming same alert)
        self.recent_alerts: Dict[str, float] = {}
        self.alert_cooldown = 30  # seconds
        
    def load_device_mappings(self):
        """Load IP to device mappings and VMA-discovered ports from SQLite database."""
        if not self.db.connected:
            return
        
        # Auto-register router if not exists
        router_ips = ["10.0.0.1", "10.0.0.254"]
        for router_ip in router_ips:
            router_id = f"router_{router_ip.replace('.', '_')}"
            if not self.db.get_device(router_id):
                self.db.register_device(router_id, {
                    "name": f"Router ({router_ip})",
                    "ip": router_ip,
                    "device_type": "router",
                    "auto_registered": True
                })
            self.ip_to_device[router_ip] = router_id
            # Monitor common ports on router
            for port in [22, 23, 80, 443, 8080]:
                self.monitored_targets[router_ip].add(port)
            
        devices = self.db.get_all_devices()
        for device_id in devices:
            device = self.db.get_device(device_id)
            if device and "info" in device:
                info = device["info"]
                if info.get("ip"):
                    ip = info["ip"]
                    self.ip_to_device[ip] = device_id
                    
                    # Load open ports from VMA scan (stored in SQLite)
                    open_ports = info.get("open_ports", [])
                    for port in open_ports:
                        if port:
                            self.monitored_targets[ip].add(int(port))
                    
            # Also check CVEs for port info
            cves = self.db.get_device_cves(device_id)
            for cve_data in cves:
                port = cve_data.get("port")
                if port:
                    device = self.db.get_device(device_id)
                    if device and "info" in device:
                        ip = device["info"].get("ip")
                        if ip:
                            self.monitored_targets[ip].add(int(port))
        
        print(f"[*] Loaded {len(self.ip_to_device)} devices from database")
        print(f"[*] Monitoring ports: {dict(self.monitored_targets)}")
    
    def import_vma_scan(self, device_ip: str, scan_results: Dict):
        """Import VMA scan results to know which ports to monitor."""
        if "services" in scan_results:
            for service in scan_results["services"]:
                port = service.get("port")
                if port:
                    self.monitored_targets[device_ip].add(int(port))
                    print(f"[+] Now monitoring {device_ip}:{port} ({service.get('name', 'unknown')})")
    
    def _should_alert(self, alert_key: str) -> bool:
        """Check if we should fire an alert (cooldown period)."""
        now = time.time()
        if alert_key in self.recent_alerts:
            if now - self.recent_alerts[alert_key] < self.alert_cooldown:
                return False
        self.recent_alerts[alert_key] = now
        return True
    
    def _cleanup_old_entries(self, tracker: List[float], window: float) -> List[float]:
        """Remove timestamps older than window."""
        cutoff = time.time() - window
        return [t for t in tracker if t > cutoff]
    
    def _detect_brute_force(self, src_ip: str, dst_ip: str, dst_port: int) -> Optional[Dict]:
        """Detect brute force: same source hitting same IP:port too fast."""
        if dst_port not in AUTH_PORTS:
            return None
            
        key = f"{dst_ip}:{dst_port}"
        now = time.time()
        
        # Add this connection
        self.connection_tracker[src_ip][key].append(now)
        
        # Cleanup old entries
        self.connection_tracker[src_ip][key] = self._cleanup_old_entries(
            self.connection_tracker[src_ip][key], 
            BRUTE_FORCE_WINDOW
        )
        
        # Check threshold
        conn_count = len(self.connection_tracker[src_ip][key])
        if conn_count >= BRUTE_FORCE_THRESHOLD:
            alert_key = f"bruteforce:{src_ip}:{key}"
            if self._should_alert(alert_key):
                return {
                    "type": "BRUTE_FORCE",
                    "description": f"Brute force attack on {AUTH_PORTS.get(dst_port, 'service')}",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "service": AUTH_PORTS.get(dst_port, "unknown"),
                    "connections_per_window": conn_count,
                    "window_seconds": BRUTE_FORCE_WINDOW,
                    "severity": "HIGH",
                }
        return None
    
    def _detect_port_scan(self, src_ip: str, dst_ip: str, dst_port: int) -> Optional[Dict]:
        """Detect port scanning: same source trying many different ports."""
        now = time.time()
        
        # Reset if window expired
        if src_ip in self.port_scan_times:
            if now - self.port_scan_times[src_ip] > PORT_SCAN_WINDOW:
                self.port_scan_tracker[src_ip][dst_ip].clear()
                self.port_scan_times[src_ip] = now
        else:
            self.port_scan_times[src_ip] = now
        
        # Track this port
        self.port_scan_tracker[src_ip][dst_ip].add(dst_port)
        
        # Check threshold
        ports_tried = len(self.port_scan_tracker[src_ip][dst_ip])
        if ports_tried >= PORT_SCAN_THRESHOLD:
            alert_key = f"portscan:{src_ip}:{dst_ip}"
            if self._should_alert(alert_key):
                return {
                    "type": "PORT_SCAN",
                    "description": f"Port scanning detected from {src_ip}",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "ports_scanned": ports_tried,
                    "sample_ports": list(self.port_scan_tracker[src_ip][dst_ip])[:20],
                    "window_seconds": PORT_SCAN_WINDOW,
                    "severity": "MEDIUM",
                }
        return None
    
    def _detect_ddos(self, src_ip: str, dst_ip: str, dst_port: int, packet_size: int) -> Optional[Dict]:
        """Detect DDoS: many sources hitting same target OR high bandwidth."""
        key = f"{dst_ip}:{dst_port}"
        now = time.time()
        tracker = self.ddos_tracker[key]
        
        # Reset if window expired
        if now - tracker["last_reset"] > DDOS_WINDOW:
            tracker["src_ips"].clear()
            tracker["timestamps"].clear()
            tracker["bytes"] = 0
            tracker["last_reset"] = now
        
        # Track this connection
        tracker["src_ips"].add(src_ip)
        tracker["timestamps"].append(now)
        tracker["bytes"] += packet_size
        
        # Check connection flood (many sources)
        unique_sources = len(tracker["src_ips"])
        conn_count = len(tracker["timestamps"])
        
        if conn_count >= DDOS_CONN_THRESHOLD:
            alert_key = f"ddos:conn:{key}"
            if self._should_alert(alert_key):
                return {
                    "type": "DDOS_CONNECTION_FLOOD",
                    "description": f"Connection flood detected on {dst_ip}:{dst_port}",
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "unique_sources": unique_sources,
                    "connections_per_window": conn_count,
                    "sample_sources": list(tracker["src_ips"])[:10],
                    "window_seconds": DDOS_WINDOW,
                    "severity": "CRITICAL",
                }
        
        # Check bandwidth flood
        bytes_per_sec = tracker["bytes"] / DDOS_WINDOW
        if bytes_per_sec >= DDOS_BANDWIDTH_THRESHOLD:
            alert_key = f"ddos:bw:{key}"
            if self._should_alert(alert_key):
                return {
                    "type": "DDOS_BANDWIDTH_FLOOD",
                    "description": f"Bandwidth flood detected on {dst_ip}:{dst_port}",
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "bytes_per_second": int(bytes_per_sec),
                    "megabits_per_second": round(bytes_per_sec * 8 / 1000000, 2),
                    "unique_sources": unique_sources,
                    "window_seconds": DDOS_WINDOW,
                    "severity": "CRITICAL",
                }
        
        return None
    
    def _detect_syn_flood(self, src_ip: str, tcp_flags) -> Optional[Dict]:
        """Detect SYN flood: too many SYN packets from same source."""
        # Check if SYN flag is set (flag value 0x02 or 'S')
        if tcp_flags & 0x02 == 0:  # Not a SYN packet
            return None
            
        now = time.time()
        self.syn_tracker[src_ip].append(now)
        
        # Cleanup old entries
        self.syn_tracker[src_ip] = self._cleanup_old_entries(
            self.syn_tracker[src_ip],
            SYN_FLOOD_WINDOW
        )
        
        syn_count = len(self.syn_tracker[src_ip])
        if syn_count >= SYN_FLOOD_THRESHOLD:
            alert_key = f"synflood:{src_ip}"
            if self._should_alert(alert_key):
                return {
                    "type": "SYN_FLOOD",
                    "description": f"SYN flood attack from {src_ip}",
                    "src_ip": src_ip,
                    "syn_packets_per_window": syn_count,
                    "window_seconds": SYN_FLOOD_WINDOW,
                    "severity": "HIGH",
                }
        return None
    
    def _check_unencrypted_payload(self, packet, src_ip: str, dst_ip: str, 
                                   dst_port: int, protocol: str) -> Optional[Dict]:
        """Check payload ONLY for unencrypted protocols."""
        if dst_port not in UNENCRYPTED_PORTS:
            return None
            
        if not packet.haslayer(Raw):
            return None
            
        try:
            payload = packet[Raw].load.decode('utf-8', errors='ignore').lower()
        except:
            return None
        
        for signature, (description, related_cves) in EXPLOIT_SIGNATURES.items():
            if signature.lower() in payload:
                return {
                    "type": "PAYLOAD_EXPLOIT",
                    "description": description,
                    "related_cves": related_cves,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "signature_matched": signature,
                    "payload_sample": payload[:100],
                    "severity": "CRITICAL" if related_cves else "HIGH",
                }
        return None
    
    def _check_monitored_target(self, dst_ip: str, dst_port: int) -> bool:
        """Check if this is a VMA-discovered port we're monitoring."""
        if dst_ip in self.monitored_targets:
            return dst_port in self.monitored_targets[dst_ip]
        return False

    def analyze_packet(self, packet):
        """Analyze a single packet using metadata-based detection."""
        self.packet_count += 1
        
        if not packet.haslayer(IP):
            return
        
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        packet_size = len(packet)
        
        # Get ports if TCP/UDP
        src_port = dst_port = 0
        protocol = "OTHER"
        tcp_flags = 0
        
        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            protocol = "TCP"
            tcp_flags = packet[TCP].flags
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            protocol = "UDP"
        
        # Determine target device
        target_device = self.ip_to_device.get(dst_ip)
        source_device = self.ip_to_device.get(src_ip)
        device_id = target_device or source_device
        
        # Update device stats
        if device_id:
            if target_device:
                self.device_stats[device_id]["packets_in"] += 1
                self.device_stats[device_id]["bytes_in"] += packet_size
                self.device_stats[device_id]["unique_sources"].add(src_ip)
            else:
                self.device_stats[device_id]["packets_out"] += 1
                self.device_stats[device_id]["bytes_out"] += packet_size
            self.device_stats[device_id]["connections"].add(f"{dst_ip}:{dst_port}")
        
        # Check if targeting a VMA-discovered service
        is_monitored = self._check_monitored_target(dst_ip, dst_port)
        
        # ========== METADATA-BASED DETECTION (works for ALL traffic) ==========
        
        alerts = []
        
        # Only process connection-initiating packets (SYN flag set, no ACK) for attack detection
        # This prevents counting response packets as attacks
        is_syn_only = (tcp_flags & 0x02) and not (tcp_flags & 0x10)  # SYN=1, ACK=0
        is_connection_packet = is_syn_only or protocol == "UDP"
        
        # 1. Brute Force Detection (rapid connections to auth ports)
        # Only count SYN packets (new connection attempts)
        if protocol == "TCP" and is_syn_only:
            alert = self._detect_brute_force(src_ip, dst_ip, dst_port)
            if alert:
                alerts.append(alert)
        
        # 2. Port Scan Detection (many different ports from same source)
        # Only count SYN packets (connection attempts to different ports)
        if protocol == "TCP" and is_syn_only:
            alert = self._detect_port_scan(src_ip, dst_ip, dst_port)
            if alert:
                alerts.append(alert)
        
        # 3. DDoS Detection (many sources OR high bandwidth to same target)
        # Works on ALL traffic - detect floods to any destination
        if is_syn_only and (is_monitored or dst_port in AUTH_PORTS or dst_port < 1024):
            alert = self._detect_ddos(src_ip, dst_ip, dst_port, packet_size)
            if alert:
                alerts.append(alert)
        
        # 4. SYN Flood Detection (only SYN packets without ACK)
        if protocol == "TCP" and is_syn_only:
            alert = self._detect_syn_flood(src_ip, tcp_flags)
            if alert:
                alerts.append(alert)
        
        # 5. Suspicious Port Detection (only on connection attempts)
        if is_connection_packet and dst_port in SUSPICIOUS_PORTS:
            alert_key = f"suspport:{src_ip}:{dst_port}"
            if self._should_alert(alert_key):
                alerts.append({
                    "type": "SUSPICIOUS_PORT",
                    "description": f"Connection to suspicious port: {SUSPICIOUS_PORTS[dst_port]}",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "reason": SUSPICIOUS_PORTS[dst_port],
                    "severity": "MEDIUM",
                })
        
        # ========== PAYLOAD INSPECTION (UNENCRYPTED only) ==========
        
        # 6. Payload-based exploit detection (FTP, Telnet, HTTP only)
        if dst_port in UNENCRYPTED_PORTS:
            alert = self._check_unencrypted_payload(packet, src_ip, dst_ip, dst_port, protocol)
            if alert:
                alerts.append(alert)
        
        # ========== LOG ALL ALERTS ==========
        
        for alert in alerts:
            self.alert_count += 1
            severity = alert.get("severity", "MEDIUM")
            alert_type = alert.get("type", "UNKNOWN")
            
            # Color output
            if severity == "CRITICAL":
                prefix = "\033[91m[!!!] CRITICAL"
            elif severity == "HIGH":
                prefix = "\033[93m[!!] HIGH"
            else:
                prefix = "\033[94m[!] MEDIUM"
            
            print(f"{prefix}: {alert['description']}\033[0m")
            print(f"      {alert_type} | {src_ip} -> {dst_ip}:{dst_port}")
            
            # Log to database - use source device (attacker) if no target device
            # Or create a generic "unknown_attacker" entry for external attacks
            log_device = target_device or source_device
            
            # If attack is FROM a registered device, log it there
            if source_device:
                log_device = source_device
                alert["attack_direction"] = "outbound"
            elif target_device:
                log_device = target_device
                alert["attack_direction"] = "inbound"
            else:
                # Neither source nor target is registered - create entry for attacker IP
                log_device = f"attacker_{src_ip.replace('.', '_')}"
                alert["attack_direction"] = "external"
                # Auto-register this attacker in database
                self.db.register_device(log_device, {
                    "name": f"External Attacker ({src_ip})",
                    "ip": src_ip,
                    "device_type": "attacker",
                    "auto_registered": True
                })
                self.ip_to_device[src_ip] = log_device
            
            alert["attacker_ip"] = src_ip
            alert["target_ip"] = dst_ip
            alert["target_port"] = dst_port
            alert["src_port"] = packet[TCP].sport if TCP in packet else None
            alert["timestamp"] = datetime.now().isoformat()
            alert["protocol"] = protocol
            
            # All detected attacks count as exploit attempts for risk scoring
            # Use DatabaseAdapter method which properly formats the data
            self.db.log_exploit_attempt(log_device, alert)
            self.exploit_count += 1
            
            # Also log as suspicious traffic for the stats
            self.suspicious_count += 1
    
    def start_monitoring(self, duration: int = 0):
        """Start traffic monitoring."""
        if not SCAPY_AVAILABLE:
            print("[!] Scapy not available. Cannot monitor traffic.")
            return
        
        self.running = True
        self.load_device_mappings()
        
        print(f"\n{'='*60}")
        print(f"DRSPA Traffic Monitor v{VERSION}")
        print(f"{'='*60}")
        print(f"Interface: {self.interface}")
        print(f"Devices monitored: {len(self.ip_to_device)}")
        print(f"Ports monitored: {sum(len(p) for p in self.monitored_targets.values())}")
        print(f"\nDetection capabilities:")
        print(f"  - Brute Force: >{BRUTE_FORCE_THRESHOLD} conn/{BRUTE_FORCE_WINDOW}s to auth ports")
        print(f"  - Port Scan: >{PORT_SCAN_THRESHOLD} ports/{PORT_SCAN_WINDOW}s")
        print(f"  - DDoS: >{DDOS_CONN_THRESHOLD} conn/{DDOS_WINDOW}s or >{DDOS_BANDWIDTH_THRESHOLD/1000000}MB/s")
        print(f"  - SYN Flood: >{SYN_FLOOD_THRESHOLD} SYN/{SYN_FLOOD_WINDOW}s")
        print(f"  - Payload inspection: ports {UNENCRYPTED_PORTS} (unencrypted)")
        print(f"{'='*60}\n")
        
        if duration > 0:
            print(f"[*] Monitoring for {duration} seconds...")
        else:
            print(f"[*] Monitoring until stopped...")
        
        try:
            if duration > 0:
                sniff(iface=self.interface, prn=self.analyze_packet, 
                      timeout=duration, store=False)
            else:
                sniff(iface=self.interface, prn=self.analyze_packet, 
                      stop_filter=lambda x: not self.running, store=False)
        except Exception as e:
            print(f"[!] Monitoring error: {e}")
        finally:
            self.running = False
            self._print_summary()
    
    def _print_summary(self):
        """Print monitoring summary."""
        print(f"\n{'='*60}")
        print(f"Monitoring Summary")
        print(f"{'='*60}")
        print(f"Packets analyzed: {self.packet_count}")
        print(f"Alerts generated: {self.alert_count}")
        print(f"  - Exploit attempts: {self.exploit_count}")
        print(f"  - Suspicious traffic: {self.suspicious_count}")
        print(f"{'='*60}\n")
    
    def stop_monitoring(self):
        """Stop traffic monitoring."""
        self.running = False
    
    def get_stats(self) -> Dict:
        """Get monitoring statistics."""
        return {
            "packets_analyzed": self.packet_count,
            "alerts_generated": self.alert_count,
            "exploit_attempts": self.exploit_count,
            "suspicious_traffic": self.suspicious_count,
            "monitored_targets": {ip: list(ports) for ip, ports in self.monitored_targets.items()},
            "device_stats": {k: {
                "packets_in": v["packets_in"],
                "packets_out": v["packets_out"],
                "bytes_in": v["bytes_in"],
                "bytes_out": v["bytes_out"],
                "unique_sources": len(v["unique_sources"]),
                "connections": list(v["connections"])[:20],
            } for k, v in self.device_stats.items()}
        }


class DeviceRiskScorer:
    """Calculates and maintains device risk scores."""
    
    def __init__(self, db: DatabaseAdapter):
        self.db = db
    
    def calculate_risk_score(self, device_id: str) -> Dict:
        """
        Calculate risk score for a device based on:
        - CVE vulnerabilities
        - Exploit attempts
        - Suspicious traffic
        - Open ports
        """
        device = self.db.get_device(device_id)
        if not device:
            return {"score": 0, "rating": "UNKNOWN", "details": "Device not found"}
        
        cves = self.db.get_device_cves(device_id)
        exploit_attempts = int(device.get("exploit_attempts", 0))
        suspicious_traffic = int(device.get("suspicious_traffic", 0))
        
        # Calculate CVE score
        cve_score = 0
        critical_count = high_count = medium_count = low_count = 0
        
        for vuln in cves:
            cve = vuln.get("cve", {})
            cvss = cve.get("cvss", 5.0)
            
            if cvss >= 9.0:
                cve_score += WEIGHT_CVE_CRITICAL
                critical_count += 1
            elif cvss >= 7.0:
                cve_score += WEIGHT_CVE_HIGH
                high_count += 1
            elif cvss >= 4.0:
                cve_score += WEIGHT_CVE_MEDIUM
                medium_count += 1
            else:
                cve_score += WEIGHT_CVE_LOW
                low_count += 1
        
        # Cap CVE score at 50
        cve_score = min(cve_score, 50)
        
        # Calculate exploit attempt score
        exploit_score = min(exploit_attempts * WEIGHT_EXPLOIT_ATTEMPT, 30)
        
        # Calculate suspicious traffic score
        suspicious_score = min(suspicious_traffic * WEIGHT_SUSPICIOUS_TRAFFIC, 20)
        
        # Total score (0-100)
        total_score = cve_score + exploit_score + suspicious_score
        total_score = min(total_score, 100)
        
        # Determine rating
        if total_score >= 80 or critical_count > 0 or exploit_attempts > 2:
            rating = "CRITICAL"
        elif total_score >= 60 or high_count >= 2 or exploit_attempts > 0:
            rating = "HIGH"
        elif total_score >= 40 or medium_count >= 2:
            rating = "MEDIUM"
        elif total_score >= 20:
            rating = "LOW"
        else:
            rating = "MINIMAL"
        
        # Update in database
        self.db.update_device_risk(device_id, total_score, rating, len(cves), exploit_attempts)
        
        return {
            "device_id": device_id,
            "score": total_score,
            "rating": rating,
            "breakdown": {
                "cve_score": cve_score,
                "exploit_score": exploit_score,
                "suspicious_score": suspicious_score,
            },
            "cve_summary": {
                "total": len(cves),
                "critical": critical_count,
                "high": high_count,
                "medium": medium_count,
                "low": low_count,
            },
            "exploit_attempts": exploit_attempts,
            "suspicious_traffic": suspicious_traffic,
        }
    
    def calculate_all_risks(self) -> Dict:
        """Calculate risk scores for all devices."""
        devices = self.db.get_all_devices()
        results = {}
        
        for device_id in devices:
            results[device_id] = self.calculate_risk_score(device_id)
        
        return results


class DRSPA:
    """
    Device Risk Scoring & Protection Agent
    Main orchestrator for device risk management.
    Uses SQLite database for persistent storage.
    """
    
    def __init__(self):
        self.db = DatabaseAdapter()
        self.traffic_analyzer = None
        self.risk_scorer = None
        
    def initialize(self) -> bool:
        """Initialize the agent."""
        if not self.db.connect():
            print("[!] Failed to connect to database. Running in limited mode.")
            return False
        
        self.risk_scorer = DeviceRiskScorer(self.db)
        return True
    
    def register_device(self, device_id: str, name: str, ip: str, mac: str = "", 
                       device_type: str = "unknown") -> bool:
        """Register a new device for monitoring."""
        device_info = {
            "name": name,
            "ip": ip,
            "mac": mac,
            "device_type": device_type,
        }
        
        success = self.db.register_device(device_id, device_info)
        if success:
            print(f"[*] Registered device: {device_id} ({ip})")
        return success
    
    def import_vma_results(self, device_id: str, vma_report: Dict = None) -> bool:
        """
        Import vulnerability scan results from VMA agent.
        Results are already in SQLite from VMA scan, just load them.
        """
        if not self.db.connected:
            print("[!] Database not connected")
            return False
        
        # Get ports from database (VMA already stored them)
        ports = self.db.get_open_ports(device_id)
        if ports:
            print(f"[+] Found {len(ports)} open ports in database")
            
            # Update traffic analyzer if running
            if self.traffic_analyzer:
                device = self.db.get_device(device_id)
                if device and "info" in device:
                    ip = device["info"].get("ip")
                    if ip:
                        for port_info in ports:
                            port = port_info.get("port")
                            if port:
                                self.traffic_analyzer.monitored_targets[ip].add(int(port))
        
        # Get CVEs from database
        cves = self.db.get_device_cves(device_id)
        if cves:
            print(f"[+] Found {len(cves)} CVEs in database")
        
        # Recalculate risk score
        if self.risk_scorer:
            risk = self.risk_scorer.calculate_risk_score(device_id)
            print(f"[*] Risk Score: {risk.get('score', 0)} ({risk.get('rating', 'UNKNOWN')})")
        
        return True
    
    def start_traffic_monitor(self, interface: str = "eth0", duration: int = 0):
        """Start traffic monitoring."""
        if not self.db.connected:
            print("[!] Database not connected. Cannot start monitoring.")
            return
        
        self.traffic_analyzer = TrafficAnalyzer(self.db, interface)
        
        # Run in background thread if duration not specified
        if duration > 0:
            self.traffic_analyzer.start_monitoring(duration)
        else:
            monitor_thread = threading.Thread(
                target=self.traffic_analyzer.start_monitoring,
                daemon=True
            )
            monitor_thread.start()
            print("[*] Traffic monitor started in background")
    
    def stop_traffic_monitor(self):
        """Stop traffic monitoring."""
        if self.traffic_analyzer:
            self.traffic_analyzer.stop_monitoring()
            print("[*] Traffic monitor stopped")
    
    def get_device_risk(self, device_id: str) -> Dict:
        """Get risk assessment for a device."""
        if not self.risk_scorer:
            return {"error": "Agent not initialized"}
        return self.risk_scorer.calculate_risk_score(device_id)
    
    def get_all_device_risks(self) -> Dict:
        """Get risk assessment for all devices."""
        if not self.risk_scorer:
            return {"error": "Agent not initialized"}
        return self.risk_scorer.calculate_all_risks()
    
    def get_exploit_attempts(self, device_id: str) -> List[Dict]:
        """Get exploit attempts for a device."""
        return self.db.get_exploit_attempts(device_id)
    
    def get_dashboard_data(self) -> Dict:
        """Get data for dashboard display."""
        stats = self.db.get_global_stats()
        device_risks = self.get_all_device_risks() if self.risk_scorer else {}
        
        traffic_stats = {}
        if self.traffic_analyzer:
            traffic_stats = self.traffic_analyzer.get_stats()
        
        return {
            "global_stats": stats,
            "device_risks": device_risks,
            "traffic_stats": traffic_stats,
            "timestamp": datetime.now().isoformat(),
        }
    
    def shutdown(self):
        """Shutdown the agent."""
        self.stop_traffic_monitor()
        self.db.disconnect()
        print("[*] DRSPA Agent shutdown complete")


# ==================== Output Functions ====================

def print_banner():
    """Print DRSPA banner."""
    banner = """
╔══════════════════════════════════════════════════════════════╗
║     DRSPA - Device Risk Scoring & Protection Agent v2.0      ║
║     Metadata-Based Detection | Works with Encrypted Traffic  ║
╠══════════════════════════════════════════════════════════════╣
║  Detection Methods:                                          ║
║  • Brute Force - Rapid connections to auth ports             ║
║  • Port Scan - Many different ports from same source         ║
║  • DDoS - Connection flood or bandwidth flood                ║
║  • SYN Flood - Too many SYN packets                          ║
║  • Payload - Unencrypted protocols only (FTP, Telnet, HTTP)  ║
╚══════════════════════════════════════════════════════════════╝
"""
    print(banner)
    if not DB_AVAILABLE:
        print("⚠️  WARNING: security_db not available. Data persistence disabled.")
        print("   Ensure security_db.py is in the same directory.\n")
    if not SCAPY_AVAILABLE:
        print("⚠️  WARNING: scapy not installed. Traffic monitoring disabled.")
        print("   Install with: pip3 install scapy\n")


def print_device_risk(risk: Dict):
    """Pretty print device risk assessment."""
    print("\n" + "=" * 60)
    print(f"         DEVICE RISK ASSESSMENT: {risk.get('device_id', 'Unknown')}")
    print("=" * 60)
    
    score = risk.get("score", 0)
    rating = risk.get("rating", "UNKNOWN")
    
    # Color-coded rating (using ASCII)
    rating_symbol = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢",
        "MINIMAL": "⚪",
    }.get(rating, "⚫")
    
    # Score bar
    bar_length = 40
    filled = int(score / 100 * bar_length)
    bar = "█" * filled + "░" * (bar_length - filled)
    
    print(f"\n{rating_symbol} Risk Rating: {rating}")
    print(f"Risk Score: {score}/100")
    print(f"[{bar}]")
    
    # Breakdown
    breakdown = risk.get("breakdown", {})
    print(f"\nScore Breakdown:")
    print(f"  • CVE Vulnerabilities: {breakdown.get('cve_score', 0)} pts")
    print(f"  • Exploit Attempts: {breakdown.get('exploit_score', 0)} pts")
    print(f"  • Suspicious Traffic: {breakdown.get('suspicious_score', 0)} pts")
    
    # CVE Summary
    cve_summary = risk.get("cve_summary", {})
    print(f"\nVulnerabilities:")
    print(f"  • Critical: {cve_summary.get('critical', 0)}")
    print(f"  • High: {cve_summary.get('high', 0)}")
    print(f"  • Medium: {cve_summary.get('medium', 0)}")
    print(f"  • Low: {cve_summary.get('low', 0)}")
    
    # Security Events
    print(f"\nSecurity Events:")
    print(f"  • Exploit Attempts: {risk.get('exploit_attempts', 0)}")
    print(f"  • Suspicious Traffic: {risk.get('suspicious_traffic', 0)}")


def print_dashboard(data: Dict):
    """Print dashboard summary."""
    print("\n" + "=" * 60)
    print("                 DRSPA DASHBOARD")
    print("=" * 60)
    
    stats = data.get("global_stats", {})
    print(f"\nNetwork Overview:")
    print(f"  • Total Devices: {stats.get('total_devices', 0)}")
    print(f"  • Total CVEs: {stats.get('total_cves', 0)}")
    print(f"  • Exploit Attempts: {stats.get('total_exploit_attempts', 0)}")
    
    dist = stats.get("risk_distribution", {})
    print(f"\nRisk Distribution:")
    print(f"  🔴 Critical: {dist.get('CRITICAL', 0)}")
    print(f"  🟠 High: {dist.get('HIGH', 0)}")
    print(f"  🟡 Medium: {dist.get('MEDIUM', 0)}")
    print(f"  🟢 Low: {dist.get('LOW', 0)}")
    print(f"  ⚪ Minimal: {dist.get('MINIMAL', 0)}")
    
    # Traffic stats
    traffic = data.get("traffic_stats", {})
    if traffic:
        print(f"\nTraffic Monitoring:")
        print(f"  • Packets Analyzed: {traffic.get('packets_analyzed', 0)}")
        print(f"  • Exploits Detected: {traffic.get('exploit_attempts', 0)}")
        print(f"  • Suspicious Traffic: {traffic.get('suspicious_traffic', 0)}")
    
    print(f"\nLast Updated: {data.get('timestamp', 'Unknown')}")


def print_exploit_log(exploits: List[Dict]):
    """Print exploit attempt log with full details."""
    print("\n" + "=" * 70)
    print("                     EXPLOIT ATTEMPTS LOG")
    print("=" * 70)
    
    if not exploits:
        print("\nNo exploit attempts detected.")
        return
    
    print(f"\nTotal: {len(exploits)} exploit attempts\n")
    
    for i, exploit in enumerate(exploits[:50], 1):
        # Get data from either top-level or nested 'details' dict
        details = exploit.get('details', {}) or {}
        
        attack_type = exploit.get('attack_type') or details.get('type', 'UNKNOWN')
        severity = exploit.get('severity') or details.get('severity', 'MEDIUM')
        description = exploit.get('description') or details.get('description', 'Unknown')
        src_ip = exploit.get('src_ip') or details.get('src_ip') or details.get('attacker_ip', '?')
        dst_ip = exploit.get('dst_ip') or details.get('dst_ip') or details.get('target_ip', '?')
        src_port = details.get('src_port', '?')
        dst_port = exploit.get('dst_port') or details.get('dst_port') or details.get('target_port', '?')
        timestamp = exploit.get('timestamp') or details.get('timestamp', 'Unknown')
        protocol = details.get('protocol', 'TCP')
        direction = details.get('attack_direction', 'unknown')
        
        # Severity color
        if severity == "CRITICAL":
            sev_icon = "🔴"
        elif severity == "HIGH":
            sev_icon = "🟠"
        elif severity == "MEDIUM":
            sev_icon = "🟡"
        else:
            sev_icon = "⚪"
        
        print(f"┌─[{i}]─────────────────────────────────────────────────────────")
        print(f"│ Time:        {timestamp}")
        print(f"│ Type:        {attack_type}")
        print(f"│ Severity:    {sev_icon} {severity}")
        print(f"│ Description: {description}")
        print(f"│ Direction:   {direction}")
        print(f"│ Source:      {src_ip}:{src_port}")
        print(f"│ Destination: {dst_ip}:{dst_port}")
        print(f"│ Protocol:    {protocol}")
        
        related_cves = exploit.get("related_cves", [])
        if related_cves:
            print(f"│ Related CVEs: {', '.join(related_cves)}")
        
        print(f"└──────────────────────────────────────────────────────────────")


# ==================== CLI Interface ====================

def main():
    """CLI entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="DRSPA - Device Risk Scoring & Protection Agent v2.1 (SQLite)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s dashboard                    # Show dashboard
  %(prog)s risk <device_id>             # Show device risk
  %(prog)s register <id> <name> <ip>    # Register a device
  %(prog)s monitor -i eth0 -d 60        # Monitor traffic for 60s
  %(prog)s exploits <device_id>         # Show exploit attempts
  %(prog)s import <device_id>           # Import VMA results from database
  %(prog)s stats                        # Show database statistics
        """
    )
    
    parser.add_argument("command", choices=["dashboard", "risk", "register", "monitor", "exploits", "import", "stats"],
                       help="Command to execute")
    parser.add_argument("args", nargs="*", help="Command arguments")
    parser.add_argument("-i", "--interface", default="eth0", help="Network interface for monitoring")
    parser.add_argument("-d", "--duration", type=int, default=0, help="Monitoring duration in seconds")
    
    args = parser.parse_args()
    
    print_banner()
    
    # Initialize agent
    agent = DRSPA()
    if not agent.initialize():
        print("[!] Warning: Running with limited functionality")
    
    try:
        if args.command == "dashboard":
            data = agent.get_dashboard_data()
            print_dashboard(data)
        
        elif args.command == "stats":
            stats = agent.db.get_global_stats()
            print("\n" + "=" * 50)
            print("DRSPA Database Statistics")
            print("=" * 50)
            print(f"Total Devices: {stats.get('total_devices', 0)}")
            print(f"Total CVEs: {stats.get('total_cves', 0)}")
            cve_sev = stats.get('cve_by_severity', {})
            print(f"  - CRITICAL: {cve_sev.get('CRITICAL', 0)}")
            print(f"  - HIGH: {cve_sev.get('HIGH', 0)}")
            print(f"  - MEDIUM: {cve_sev.get('MEDIUM', 0)}")
            print(f"  - LOW: {cve_sev.get('LOW', 0)}")
            print(f"Total Exploit Attempts: {stats.get('total_exploit_attempts', 0)}")
            
        elif args.command == "risk":
            if not args.args:
                print("[!] Usage: risk <device_id>")
                return
            device_id = args.args[0]
            risk = agent.get_device_risk(device_id)
            print_device_risk(risk)
            
        elif args.command == "register":
            if len(args.args) < 3:
                print("[!] Usage: register <device_id> <name> <ip>")
                return
            device_id, name, ip = args.args[0], args.args[1], args.args[2]
            agent.register_device(device_id, name, ip)
            
        elif args.command == "monitor":
            print(f"[*] Starting traffic monitor on {args.interface}...")
            agent.start_traffic_monitor(interface=args.interface, duration=args.duration)
            if args.duration == 0:
                print("[*] Press Ctrl+C to stop")
                try:
                    while True:
                        time.sleep(1)
                except KeyboardInterrupt:
                    pass
            stats = agent.traffic_analyzer.get_stats() if agent.traffic_analyzer else {}
            print(f"\n[*] Monitoring complete. Stats: {stats}")
            
        elif args.command == "exploits":
            if args.args:
                device_id = args.args[0]
                exploits = agent.get_exploit_attempts(device_id)
            else:
                # Show all exploits if no device specified
                exploits = agent.db.get_exploit_attempts(None, limit=100)
            print_exploit_log(exploits)
            
        elif args.command == "import":
            if not args.args:
                print("[!] Usage: import <device_id>")
                return
            device_id = args.args[0]
            # Import from SQLite database (VMA already stored the results)
            agent.import_vma_results(device_id)
            
    finally:
        agent.shutdown()


if __name__ == "__main__":
    main()
