import threading
import time
from scapy.all import sniff, ARP
from feature_extractor import PacketFeatureExtractor
from scanner import NetworkScanner
import pandas as pd
import pickle
import numpy as np
import warnings
import xgboost as xgb
warnings.filterwarnings("ignore")

# Global Device Inventory
INVENTORY = {}
inventory_lock = threading.Lock()

# Configuration
SMA_ENDPOINT = "http://localhost:9000/api/alert" # Mock Endpoint for SMA

class NetworkDiscoveryAgent:
    def __init__(self, subnet="192.168.1.0/24", interface=None):
        self.scanner = NetworkScanner(subnet)
        self.extractor = PacketFeatureExtractor()
        self.interface = interface
        self.interface = interface
        self.running = True
        
        # Load ML Model
        print("[*] Loading ML Model...")
        try:
            with open("rf_model.pkl", "rb") as f:
                self.model = pickle.load(f)
            with open("label_encoder.pkl", "rb") as f:
                self.le = pickle.load(f)
            print("[+] Model loaded successfully.")
        except FileNotFoundError:
            print("[-] Model not found. Please run train_model.py first.")
            self.model = None

    def start_active_scan(self):
        """Runs ARP scan periodically."""
        while self.running:
            devices = self.scanner.scan()
            with inventory_lock:
                for d in devices:
                    mac = d['mac']
                    if mac not in INVENTORY:
                        INVENTORY[mac] = d
                        INVENTORY[mac]['type'] = 'Unknown'
                        INVENTORY[mac]['packet_count'] = 0
                        print(f"[+] New Device Discovered: {d['ip']} ({mac}) - {d['vendor']}")
                        
                        # Trigger Advanced Scan in background
                        os_info = self.scanner.scan_os(d['ip'])
                        banner = self.scanner.get_http_banner(d['ip'])
                        
                        with inventory_lock:
                             INVENTORY[mac]['os'] = os_info
                             if banner:
                                 INVENTORY[mac]['http_banner'] = banner
                             
                             print(f"    -> OS: {os_info}")
                             if banner:
                                 print(f"    -> HTTP: {banner}")

                        # Send Alert to SMA
                        self.send_sma_alert(INVENTORY[mac])
                        
                        # Dump Inventory to File
                        self.dump_inventory()

    def dump_inventory(self):
        """Dumps current inventory to a JSON file."""
        import json
        try:
            with inventory_lock:
                with open("/var/log/nda_inventory.json", "w") as f:
                    json.dump(INVENTORY, f, indent=4)
        except Exception as e:
            print(f"[-] Failed to dump inventory: {e}")
                        
    def send_sma_alert(self, device_info):
        """Sends a JSON alert to the Security Management Agent."""
        try:
            # Prepare payload
            payload = {
                "event": "NEW_DEVICE",
                "mac": device_info.get('mac'),
                "ip": device_info.get('ip'),
                "vendor": device_info.get('vendor'),
                "os": device_info.get('os'),
                "type": device_info.get('type', 'Unknown'),
                "timestamp": time.time()
            }
            # requests.post(SMA_ENDPOINT, json=payload, timeout=1)
            # For demo, just log it
            print(f"[*] SMA Alert Sent for {device_info.get('mac')}")
        except Exception as e:
            print(f"[-] SMA Alert Failed: {e}")
            time.sleep(30)

    def packet_callback(self, packet):
        """Process each captured packet."""
        
        # Ignore ARP for feature extraction (as per paper)
        if packet.haslayer(ARP):
            return

        try:
            # 1. Extract Features
            features = self.extractor.extract(packet)
            
            # 2. Identify Source MAC
            src_mac = packet.src if hasattr(packet, 'src') else None
            
            if src_mac and src_mac in INVENTORY:
                with inventory_lock:
                    # Update stats
                    INVENTORY[src_mac]['packet_count'] += 1
                
                    if self.model:
                        # Predicton expects [n_samples, n_features]
                        vector = np.array(features).reshape(1, -1)
                        
                        # Use predict_proba for confidence score
                        probs = self.model.predict_proba(vector)[0]
                        pred_idx = np.argmax(probs)
                        confidence = probs[pred_idx]
                        
                        pred_label = self.le.inverse_transform([pred_idx])[0]
                        
                        with inventory_lock:
                            # Update Device Type (Simple majority voting logic or overwrite)
                            INVENTORY[src_mac]['type'] = pred_label
                            INVENTORY[src_mac]['confidence'] = float(confidence)
                            
                            # Debug print every 10 packets
                            if INVENTORY[src_mac]['packet_count'] % 10 == 0:
                                print(f"[*] Analysis ({src_mac}) -> Classified as: {pred_label} ({confidence:.2f})")
                            
                            # Dump Inventory to File
                            self.dump_inventory()
                        
                        # Debug print every 10 packets
                        if INVENTORY[src_mac]['packet_count'] % 10 == 0:
                            print(f"[*] Analysis ({src_mac}) -> Classified as: {pred_label} (Vendor: {INVENTORY[src_mac]['vendor']})")
        
        except Exception as e:
            # print(f"Error processing packet: {e}")
            pass

    def start(self):
        print("=== Network Discovery Agent (NDA) Started ===")
        
        # Start Scanner Thread
        scan_thread = threading.Thread(target=self.start_active_scan, daemon=True)
        scan_thread.start()
        
        # Start Sniffer (Main Thread)
        print(f"[*] Starting passive capture on interface: {self.interface or 'default'}...")
        try:
            sniff(iface=self.interface, prn=self.packet_callback, store=0)
        except KeyboardInterrupt:
            print("\nStopping Agent...")
            self.running = False


if __name__ == "__main__":
    # You might need to change the interface name (e.g., 'wlan0', 'eth0')
    agent = NetworkDiscoveryAgent(subnet="192.168.1.0/24", interface=None)
    agent.start()
