from scapy.all import srp, Ether, ARP, IP, UDP, DNS, DNSQR
import requests
import time
import nmap
import socket
import struct
import time

class NetworkScanner:
    def __init__(self, subnet="192.168.1.0/24"):
        self.subnet = subnet
        self.device_cache = {} # MAC -> Metadata
        try:
            self.nm = nmap.PortScanner()
        except:
            print("[-] Nmap not found. OS fingerprinting will be disabled.")
            self.nm = None

    def scan(self):
        """
        Performs an ARP scan on the subnet.
        Returns a list of dicts: {'ip': ..., 'mac': ...}
        """
        print(f"[*] Scanning subnet {self.subnet}...")
        
        # Create ARP Request
        arp = ARP(pdst=self.subnet)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether/arp

        # Send and receive
        result = srp(packet, timeout=3, verbose=0)[0]

        devices = []
        for sent, received in result:
            device = {
                'ip': received.psrc,
                'mac': received.hwsrc,
                'vendor': self.get_vendor(received.hwsrc)
            }
            devices.append(device)
            # Update cache
            self.device_cache[device['mac']] = device
            
            # --- Advanced Scanning ---
            # 1. Hostname via mDNS
            hostname = self.get_hostname_mdns(device['ip'])
            if hostname:
                device['hostname'] = hostname
            
            # 2. OS via Nmap
            # device['os'] = self.scan_os(device['ip'])

            # 3. HTTP Banner
            banner = self.get_http_banner(device['ip'])
            if banner:
                device['http_banner'] = banner
            
        return devices

    def get_http_banner(self, ip, ports=[80, 8080]):
        """
        Attempts to grab HTTP Server header.
        """
        for port in ports:
            try:
                url = f"http://{ip}:{port}"
                resp = requests.head(url, timeout=1)
                server = resp.headers.get('Server')
                if server:
                    return f"{server} (Port {port})"
            except:
                pass
        return None

    def get_hostname_mdns(self, ip):
        """
        Sends a simple mDNS query to get the hostname.
        """
        try:
            # Standard mDNS query to 224.0.0.251:5353
            # Simple reverse DNS lookup logic usually works better via system resolver
            try:
                # Basic reverse DNS
                return socket.gethostbyaddr(ip)[0]
            except:
                pass
            return None
        except:
            return None

    def scan_os(self, ip):
        """
        Uses Nmap to guess the OS.
        """
        if not self.nm:
            return "Unknown (Nmap missing)"
        
        try:
            # -O enables OS detection
            self.nm.scan(ip, arguments="-O --max-retries 1 --host-timeout 2s")
            
            if ip in self.nm.all_hosts():
                if 'osmatch' in self.nm[ip] and len(self.nm[ip]['osmatch']) > 0:
                    return self.nm[ip]['osmatch'][0]['name']
                    
        except Exception as e:
            print(f"[-] Nmap Error: {e}")
            
        return "Unknown"

    def get_vendor(self, mac):
        """
        Offline OUI lookup (simulated for now, can use an APi or local DB).
        """
        # Simple local lookup for demo purposes
        oui = mac.replace(":", "")[:6].upper()
        
        # Common OUIs
        vendors = {
            "B827EB": "Raspberry Pi",
            "D83ADD": "Espressif (ESP32)",
            "001132": "Synology",
            "F01898": "Apple",
            "001A79": "Telecom"
        }
        
        return vendors.get(oui, "Unknown Vendor")

    def continuous_scan(self, interval=60):
        while True:
            devices = self.scan()
            print(f"[*] Active Devices: {len(devices)}")
            for d in devices:
                print(f"    - {d['ip']} ({d['mac']}) : {d['vendor']}")
            time.sleep(interval)
