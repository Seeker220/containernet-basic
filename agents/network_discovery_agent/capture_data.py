import argparse
import csv
import os
from scapy.all import sniff, ARP
from feature_extractor import PacketFeatureExtractor

# Output file
OUTPUT_FILE = "training_data.csv"

def capture_and_label(label, interface=None, packet_count=1000):
    extractor = PacketFeatureExtractor()
    count = 0
    
    # Check if file exists to write header
    file_exists = os.path.isfile(OUTPUT_FILE)
    
    print(f"[*] Starting capture for label '{label}'...")
    print(f"[*] Target: {packet_count} packets")
    print(f"[*] Output: {OUTPUT_FILE}")

    with open(OUTPUT_FILE, mode='a', newline='') as f:
        writer = csv.writer(f)
        
        # If new file, we'd theoretically write header, but our current training_data.csv 
        # has a specific header from the old dataset. 
        # For simplicity, we assume we are appending to the existing file which has headers.
        
        def packet_callback(packet):
            nonlocal count
            if packet.haslayer(ARP):
                return
            
            try:
                # Extract features
                features = extractor.extract(packet)
                
                # Append Protocol (already in features) and Label
                # features structure: [pck_size, ..., entropy, proto_id]
                # CSV structure needs: ..., entropy, MAC, Protocol, Label
                # Wait, let's check train_model.py again.
                # X = df.drop(columns=['MAC', 'Label'])
                # So the CSV *must* have MAC and Label columns for compatibility.
                
                # Reconstruct row: features + [FakeMAC, Label]
                # We need to insert MAC before Protocol? 
                # Let's check the CSV header order from debug output earlier.
                # ..., entropy, MAC, Protocol, Label
                
                # My feature extractor returns: [..., entropy, proto_id]
                # So I need to pop proto_id, add MAC, add proto_id, add Label.
                
                proto_id = features.pop() # Remove last element (Protocol)
                
                src_mac = packet.src if hasattr(packet, 'src') else "00:00:00:00:00:00"
                
                # output row: features + [src_mac, proto_id, label]
                row = features + [src_mac, proto_id, label]
                
                writer.writerow(row)
                f.flush()
                
                count += 1
                if count % 10 == 0:
                    print(f"\r[+] Captured {count}/{packet_count} packets", end="")
                    
                if count >= packet_count:
                    return False # Stop sniffer (only works with stop_filter in newer scapy or simple check)
                    
            except Exception as e:
                # print(f"Error: {e}")
                pass

        # Start Sniffing
        # stop_filter needs a function that returns True to stop
        sniff(iface=interface, prn=packet_callback, count=packet_count, store=0)
    
    print(f"\n[+] Done! Added {count} samples for '{label}' to {OUTPUT_FILE}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Capture traffic and create labeled training data.")
    parser.add_argument("label", help="The label for the device (e.g., 'MyIPhone', 'SmartBulb')")
    parser.add_argument("-c", "--count", type=int, default=1000, help="Number of packets to capture")
    parser.add_argument("-i", "--interface", help="Network interface to use (e.g., wlan0)")
    
    args = parser.parse_args()
    
    capture_and_label(args.label, args.interface, args.count)
