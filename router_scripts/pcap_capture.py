#!/usr/bin/env python3
"""
PCAP Capture for Router - Captures all network traffic through the router.
Saves packets to pcap files for later analysis with Wireshark or other tools.
"""

from scapy.all import sniff, wrpcap, PcapWriter
from datetime import datetime
import os
import sys
import signal
import threading
import time
import argparse

# Default configuration
PCAP_DIR = "/var/log/pcap"
DEFAULT_INTERFACE = "router-eth0"
MAX_FILE_SIZE_MB = 100  # Rotate file after this size
MAX_PACKETS_PER_FILE = 100000  # Rotate after this many packets

class PcapCapture:
    def __init__(self, interface=DEFAULT_INTERFACE, output_dir=PCAP_DIR, 
                 rotate_size_mb=MAX_FILE_SIZE_MB, rotate_packets=MAX_PACKETS_PER_FILE,
                 filter_expr=None):
        """
        Initialize PCAP capture.
        
        Args:
            interface: Network interface to capture on
            output_dir: Directory to store pcap files
            rotate_size_mb: Rotate file after reaching this size (MB)
            rotate_packets: Rotate file after this many packets
            filter_expr: BPF filter expression (e.g., "tcp port 80")
        """
        self.interface = interface
        self.output_dir = output_dir
        self.rotate_size_mb = rotate_size_mb
        self.rotate_packets = rotate_packets
        self.filter_expr = filter_expr
        
        self.current_file = None
        self.pcap_writer = None
        self.packet_count = 0
        self.total_packets = 0
        self.file_count = 0
        self.running = False
        self.start_time = None
        
        # Ensure output directory exists
        os.makedirs(self.output_dir, exist_ok=True)
        
        # Setup signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
        
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals gracefully."""
        print(f"\n[*] Received signal {signum}, stopping capture...")
        self.stop()
        
    def _get_new_filename(self):
        """Generate a new pcap filename with timestamp."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"capture_{timestamp}_{self.file_count:04d}.pcap"
        return os.path.join(self.output_dir, filename)
    
    def _rotate_file(self):
        """Rotate to a new pcap file."""
        if self.pcap_writer:
            self.pcap_writer.close()
            print(f"[*] Closed: {self.current_file} ({self.packet_count} packets)")
            
        self.file_count += 1
        self.current_file = self._get_new_filename()
        self.pcap_writer = PcapWriter(self.current_file, append=True, sync=True)
        self.packet_count = 0
        print(f"[*] New capture file: {self.current_file}")
        
    def _should_rotate(self):
        """Check if file rotation is needed."""
        if self.packet_count >= self.rotate_packets:
            return True
        if self.current_file and os.path.exists(self.current_file):
            size_mb = os.path.getsize(self.current_file) / (1024 * 1024)
            if size_mb >= self.rotate_size_mb:
                return True
        return False
    
    def _packet_callback(self, packet):
        """Process and save captured packets."""
        try:
            if self._should_rotate():
                self._rotate_file()
                
            self.pcap_writer.write(packet)
            self.packet_count += 1
            self.total_packets += 1
            
            # Print periodic status
            if self.total_packets % 1000 == 0:
                elapsed = time.time() - self.start_time
                rate = self.total_packets / elapsed if elapsed > 0 else 0
                print(f"[*] Captured {self.total_packets} packets ({rate:.1f} pkt/s)")
                
        except Exception as e:
            print(f"[!] Error writing packet: {e}")
            
    def start(self):
        """Start packet capture."""
        print(f"[*] Starting PCAP capture on interface: {self.interface}")
        print(f"[*] Output directory: {self.output_dir}")
        if self.filter_expr:
            print(f"[*] Filter: {self.filter_expr}")
        print(f"[*] File rotation: {self.rotate_size_mb}MB or {self.rotate_packets} packets")
        print("[*] Press Ctrl+C to stop capture\n")
        
        self.running = True
        self.start_time = time.time()
        self._rotate_file()  # Create first file
        
        try:
            sniff(
                iface=self.interface,
                filter=self.filter_expr,
                prn=self._packet_callback,
                store=0,
                stop_filter=lambda x: not self.running
            )
        except Exception as e:
            print(f"[!] Capture error: {e}")
        finally:
            self.stop()
            
    def stop(self):
        """Stop packet capture and cleanup."""
        self.running = False
        
        if self.pcap_writer:
            self.pcap_writer.close()
            
        elapsed = time.time() - self.start_time if self.start_time else 0
        print(f"\n[*] Capture stopped")
        print(f"[*] Total packets captured: {self.total_packets}")
        print(f"[*] Total files created: {self.file_count}")
        print(f"[*] Duration: {elapsed:.1f} seconds")
        print(f"[*] PCAP files saved to: {self.output_dir}")
        
    def list_captures(self):
        """List all captured pcap files."""
        files = sorted([f for f in os.listdir(self.output_dir) if f.endswith('.pcap')])
        if not files:
            print("[*] No capture files found")
            return []
            
        print(f"\n[*] Capture files in {self.output_dir}:")
        print("-" * 60)
        total_size = 0
        for f in files:
            filepath = os.path.join(self.output_dir, f)
            size = os.path.getsize(filepath)
            total_size += size
            print(f"  {f} ({size/1024/1024:.2f} MB)")
        print("-" * 60)
        print(f"  Total: {len(files)} files, {total_size/1024/1024:.2f} MB\n")
        return files


def merge_pcaps(output_dir=PCAP_DIR, output_file=None):
    """
    Merge all pcap files in directory into a single file.
    
    Args:
        output_dir: Directory containing pcap files
        output_file: Output merged file path (default: merged_<timestamp>.pcap)
    """
    from scapy.all import rdpcap
    
    files = sorted([os.path.join(output_dir, f) 
                   for f in os.listdir(output_dir) 
                   if f.endswith('.pcap') and not f.startswith('merged_')])
    
    if not files:
        print("[*] No pcap files to merge")
        return None
        
    if output_file is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = os.path.join(output_dir, f"merged_{timestamp}.pcap")
    
    print(f"[*] Merging {len(files)} pcap files...")
    
    all_packets = []
    for f in files:
        print(f"  Reading: {os.path.basename(f)}")
        packets = rdpcap(f)
        all_packets.extend(packets)
        
    print(f"[*] Writing merged file: {output_file}")
    wrpcap(output_file, all_packets)
    print(f"[*] Merged {len(all_packets)} packets into {output_file}")
    
    return output_file


def main():
    """Main entry point with argument parsing."""
    parser = argparse.ArgumentParser(
        description="Capture all network traffic through the router to PCAP files"
    )
    parser.add_argument(
        '-i', '--interface',
        default=DEFAULT_INTERFACE,
        help=f"Network interface to capture on (default: {DEFAULT_INTERFACE})"
    )
    parser.add_argument(
        '-o', '--output-dir',
        default=PCAP_DIR,
        help=f"Directory to store pcap files (default: {PCAP_DIR})"
    )
    parser.add_argument(
        '-f', '--filter',
        default=None,
        help="BPF filter expression (e.g., 'tcp port 80', 'host 10.0.0.10')"
    )
    parser.add_argument(
        '-s', '--rotate-size',
        type=int,
        default=MAX_FILE_SIZE_MB,
        help=f"Rotate file after this size in MB (default: {MAX_FILE_SIZE_MB})"
    )
    parser.add_argument(
        '-p', '--rotate-packets',
        type=int,
        default=MAX_PACKETS_PER_FILE,
        help=f"Rotate file after this many packets (default: {MAX_PACKETS_PER_FILE})"
    )
    parser.add_argument(
        '--list',
        action='store_true',
        help="List all captured pcap files"
    )
    parser.add_argument(
        '--merge',
        action='store_true',
        help="Merge all pcap files into one"
    )
    
    args = parser.parse_args()
    
    if args.list:
        capture = PcapCapture(output_dir=args.output_dir)
        capture.list_captures()
        return
        
    if args.merge:
        merge_pcaps(output_dir=args.output_dir)
        return
    
    capture = PcapCapture(
        interface=args.interface,
        output_dir=args.output_dir,
        rotate_size_mb=args.rotate_size,
        rotate_packets=args.rotate_packets,
        filter_expr=args.filter
    )
    capture.start()


if __name__ == "__main__":
    main()
