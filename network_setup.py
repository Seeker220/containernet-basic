#!/usr/bin/env python3
"""
Containernet Network Setup with Intelligent Router and IoT Devices

This script creates a virtual network with:
- An intelligent router container with NAT, DNS, and logging capabilities
- Four IoT device containers (SmartTV, Bulb, Fridge, PC)
- Dynamic onboarding capability to connect devices at runtime
"""

from mininet.net import Containernet
from mininet.node import Controller
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import info, setLogLevel
import time
import subprocess

# Version
VERSION = "1.0.3"

# Network configuration
ROUTER_IP = "10.0.0.1"
NETWORK_PREFIX = "10.0.0"
SUBNET_MASK = "255.255.255.0"
CIDR = "24"

# Device IP assignments
DEVICE_IPS = {
    "SmartTV": f"{NETWORK_PREFIX}.10",
    "Bulb": f"{NETWORK_PREFIX}.20",
    "Fridge": f"{NETWORK_PREFIX}.30",
    "PC": f"{NETWORK_PREFIX}.40",
    "Laptop": f"{NETWORK_PREFIX}.50"
}

# Custom MAC addresses for vendor identification (OUI)
DEVICE_MACS = {
    "SmartTV": "bc:e1:43:00:00:10",  # Apple Inc. (Apple TV)
    "Bulb": "24:0a:c4:00:00:20",     # Espressif (IoT)
    "Fridge": "00:01:02:03:04:05",   # Generic
    "PC": "00:1b:63:00:00:40",       # Apple Inc.
    "Laptop": "00:50:56:00:00:50"    # VMware (common for VMs/testing)
}

class ContainernetNetwork:
    def __init__(self):
        """Initialize the Containernet network."""
        self.net = None
        self.router = None
        self.devices = {}
        self.switch = None
        self.nat = None
        
    def build_network(self):
        """Build the network infrastructure."""
        info("*** Creating Containernet network\n")
        self.net = Containernet(controller=Controller)
        
        info("*** Adding controller\n")
        self.net.addController('c0')
        
        info("*** Adding switch\n")
        self.switch = self.net.addSwitch('s1')
        
        info("*** Building router Docker image\n")
        # Build the router Docker image
        subprocess.run([
            "docker", "build", 
            "-t", "router:latest",
            "-f", "dockerfiles/Dockerfile.router",
            "."
        ], check=True)
        
        info("*** Building IoT device Docker image\n")
        # Build the IoT device Docker image
        subprocess.run([
            "docker", "build",
            "-t", "iot-device:latest", 
            "-f", "dockerfiles/Dockerfile.iot",
            "."
        ], check=True)
        
        info("*** Building Laptop Docker image (vulnerable services)\n")
        # Build the Laptop Docker image with multiple services
        subprocess.run([
            "docker", "build",
            "-t", "laptop:latest", 
            "-f", "dockerfiles/Dockerfile.laptop",
            "."
        ], check=True)
        
        info("*** Adding router container\n")
        self.router = self.net.addDocker(
            'router',
            ip=f'{ROUTER_IP}/{CIDR}',
            dimage="router:latest",
            privileged=True,
            environment={"CONTAINER_NAME": "router"}
        )
        
        info("*** Linking router to switch\n")
        self.net.addLink(self.router, self.switch)
        
        info("*** Adding IoT device containers (not connected)\n")
        # Create IoT devices but don't connect them yet
        for device_name in ["SmartTV", "Bulb", "Fridge", "PC"]:
            info(f"    Adding {device_name}\n")
            device = self.net.addDocker(
                device_name,
                dimage="iot-device:latest",
                environment={"CONTAINER_NAME": device_name}
            )
            self.devices[device_name] = device
        
        # Add Laptop with multiple exposed services
        info("    Adding Laptop (multi-service)\n")
        laptop = self.net.addDocker(
            "Laptop",
            dimage="laptop:latest",
            environment={"CONTAINER_NAME": "Laptop"}
        )
        self.devices["Laptop"] = laptop
        
        info("*** Adding NAT for internet connectivity\n")
        self.nat = self.net.addNAT(
            name='nat0',
            connect=self.switch,
            ip=f'{NETWORK_PREFIX}.254/{CIDR}'
        )
        self.nat.configDefault()
        
        # Attach methods to net object for CLI access
        self.net.onboard_device = self.onboard_device
        self.net.test_device_connectivity = self.test_device_connectivity
        self.net.show_router_logs = self.show_router_logs
        self.net.discover_devices = self.discover_devices
        
        self.net.block_domain = self.block_domain
        self.net.unblock_domain = self.unblock_domain
        self.net.block_ip = self.block_ip
        self.net.unblock_ip = self.unblock_ip
        self.net.show_blacklist = self.show_blacklist
        
        # PCAP capture methods
        self.net.start_pcap_capture = self.start_pcap_capture
        self.net.stop_pcap_capture = self.stop_pcap_capture
        self.net.list_pcap_files = self.list_pcap_files
        self.net.merge_pcap_files = self.merge_pcap_files
        self.net.export_pcap = self.export_pcap
        self.net.show_pcap_stats = self.show_pcap_stats
        
        # VMA (Vulnerability Management Agent) methods
        self.net.scan_device = self.scan_device
        self.net.scan_ip = self.scan_ip
        self.net.scan_all_devices = self.scan_all_devices

    def start_network(self):
        """Start the network."""
        info("*** Starting network\n")
        self.net.start()
        
        info("*** Configuring router\n")
        self._configure_router()
        
        info("\n*** Network is ready!\n")
        info("*** Version: %s\n" % VERSION)
        info("*** Router IP: %s\n" % ROUTER_IP)
        info("*** Available devices: %s\n" % list(self.devices.keys()))
        info("*** Use onboard_device('<device_name>') to connect a device\n")
        
    def _configure_router(self):
        """Configure the router with NAT, DNS, and logging."""
        info("  Configuring DNS for router (Google DNS)...\n")
        self.router.cmd("echo 'nameserver 8.8.8.8' > /etc/resolv.conf")
        self.router.cmd("echo 'nameserver 8.8.4.4' >> /etc/resolv.conf")
        
        info("  Setting default gateway for router...\n")
        self.router.cmd(f"ip route add default via {NETWORK_PREFIX}.254")

        info("  Setting up NAT and IP forwarding...\n")
        self.router.cmd("sysctl -w net.ipv4.conf.all.send_redirects=0")
        self.router.cmd("/usr/local/bin/setup_nat.sh")
        
        info("  Starting dnsmasq for DHCP (DNS disabled)...\n")
        self.router.cmd("service dnsmasq start")
        
        info("  Starting packet logger in background...\n")
        self.router.cmd("python3 /usr/local/bin/packet_logger.py > /var/log/packet_logger.out 2>&1 &")
        
        info("  Starting Blacklist DNS Proxy...\n")
        self.router.cmd("python3 /usr/local/bin/dns_proxy.py > /var/log/dns_proxy.out 2>&1 &")
        
        info("  Starting IP Blacklist Manager...\n")
        self.router.cmd("python3 /usr/local/bin/apply_blacklist.py > /var/log/blacklist_manager.out 2>&1 &")
        
        info("  Starting Transparent Proxy (LAN Isolation)...\n")
        self.router.cmd("python3 /usr/local/bin/transparent_proxy.py > /var/log/transparent_proxy.out 2>&1 &")
        
        info("  Starting PCAP Capture (Full traffic recording)...\n")
        self.router.cmd("python3 /usr/local/bin/pcap_capture.py -o /var/log/pcap > /var/log/pcap_capture.out 2>&1 &")
        
        # Verify Services
        info("  Verifying services...\n")
        time.sleep(2)
        
        # Check if DNS Proxy is listening on port 53
        retry_count = 0
        while retry_count < 5:
            check = self.router.cmd("netstat -tuln | grep :53")
            if ":53" in check:
                info("  ✓ DNS Proxy active\n")
                break
            info("  . Waiting for DNS Proxy...\n")
            time.sleep(1)
            retry_count += 1
            
        if retry_count == 5:
            info("  ⚠️ WARNING: DNS Proxy might not be running. check /var/log/dns_proxy.out\n")
        
    def onboard_device(self, device_name):
        """
        Dynamically onboard a device to the network.
        
        Args:
            device_name: Name of the device to onboard (e.g., "SmartTV")
        """
        if device_name not in self.devices:
            info(f"*** Error: Device '{device_name}' not found\n")
            info(f"*** Available devices: {list(self.devices.keys())}\n")
            return False
            
        device = self.devices[device_name]
        device_ip = DEVICE_IPS[device_name]
        
        info(f"*** Onboarding {device_name}...\n")
        
        # Check if already connected by checking if eth1 exists
        result = device.cmd("ip link show eth1 2>&1")
        if "does not exist" not in result and "Cannot find device" not in result:
             # Interface exists, check if it has the correct IP
             ip_check = device.cmd(f"ip addr show eth1 | grep {device_ip}")
             if device_ip in ip_check:
                 info(f"*** {device_name} is already onboarded\n")
                 return True
        
        # Add link to switch, explicitly naming interface eth1 and setting MAC
        mac_addr = DEVICE_MACS.get(device_name)
        info(f"  Linking {device_name} to switch (MAC: {mac_addr})...\n")
        self.net.addLink(device, self.switch, intfName1='eth1', addr1=mac_addr)
        
        # Wait for interface to come up
        time.sleep(1)
        
        # Configure IP address via DHCP
        info(f"  Requesting IP via DHCP on eth1...\n")
        # Ensure interface is up
        device.cmd(f"ip link set eth1 up")
        # Run dhclient (v for verbose, we might not see output but it helps debug)
        device.cmd(f"dhclient -v eth1")
        
        # Verify IP assignment
        res = device.cmd(f"ip addr show eth1")
        info(f"  Assigned IP details: {res}\n")

        # FIX: Force DNS to Router IP (10.0.0.1)
        device.cmd("echo 'nameserver 10.0.0.1' > /etc/resolv.conf")
        
        # FIX: Force DNS to Router IP (10.0.0.1)
        device.cmd("echo 'nameserver 10.0.0.1' > /etc/resolv.conf")
        
        # Remove default route via eth0 (docker network) and set default to router
        device.cmd("ip route del default")
        device.cmd(f"ip route add default via {ROUTER_IP} dev eth1")
        
        info(f"  Announcing presence on network...\n")
        # Announce presence via ARP (using valid MAC)
        device.cmd(f"arping -c 3 -I eth1 -S {mac_addr} {ROUTER_IP}")
        
        time.sleep(1)
        
        # Get the actual DHCP-assigned IP for display
        actual_ip = device.cmd("ip -4 addr show eth1 | grep -oP 'inet \\K[\\d.]+'").strip()
        if not actual_ip:
            actual_ip = device_ip  # Fallback to static mapping
        
        info(f"*** {device_name} onboarded successfully!\n")
        info(f"    IP: {actual_ip}\n")
        info(f"    Gateway: {ROUTER_IP}\n")

        # Basic OVS Port Security
        try:
             # Find the switch port for this device (usually s1-ethX where X corresponds to order but we find strict name)
             # The device connects to switch via eth1. The switch side is typically s1-eth<N>
             # We rely on Mininet's link structure.
             port_cmd = f"ovs-vsctl --columns=name,ofport list Interface | grep -A1 's1-eth'"
             # This is tricky. Let's just find the port number dynamically by parsing ovs-ofctl show s1
             
             # Simpler: Get the interface name on the switch
             # In Mininet, self.net.links contains link objects
             switch_intf = None
             for link in self.net.links:
                 if link.intf1.node == device and link.intf2.node == self.switch:
                     switch_intf = link.intf2.name
                 elif link.intf2.node == device and link.intf1.node == self.switch:
                     switch_intf = link.intf1.name
             
             if switch_intf:
                  # Get OpenFlow port number
                  port_num = subprocess.getoutput(f"ovs-vsctl get Interface {switch_intf} ofport")
                  if port_num and port_num.isdigit():
                       info(f"  Securing Switch Port {port_num} ({switch_intf})...\n")
                       
                       # 1. ALLOW valid MAC on this port
                       # We need to ensure this jumps to our traffic interception logic (Priority 100/50). 
                       # Since our interception logic matches "in_port=1" (Router) or "output:1" (Everything else),
                       # We just need to PASS valid traffic to lower priorities.
                       # BUT, if we use NORMAL, it might bypass our redirection rules if higher priority.
                       # Wait, we want to FILTER first, then Process.
                       # So Port Security = Highest Priority.
                       # Valid MAC -> Resubmit to Table 0 (next priority) OR just let it fall through?
                       # OVS doesn't "fall through" unless we use goto_table or specific logic.
                       # Correction: If we match Py 2000, we must specify action. 
                       # Action=NORMAL would switch normally (bypassing our PROXY redirection).
                       # Action=resubmit(,0) would loop.
                       
                       # Better Strategy:
                       # Priority 2000: Match Port + Valid MAC -> Usage: resubmit(,0) isn't right if we are in table 0.
                       # We should DROP invalid.
                       # Priority 2000: Match Port + INVALID MAC (How? cannot negate easily without many rules)
                       # Standard way:
                       # Priority 2000: Match Port + Valid MAC -> Goto Next Flow (Use 'normal' if we werent redirecting, but we are)
                       # Since we are essentially hijacking layer 2, we can just REPLICATE the redirection rule here for valid packets.
                       # Action: output:1 (Send to Router)
                       
                       # 1. INGRESS: Device -> Router (anti-spoofing + MAC rewrite for stealth ARP)
                       # Get the Router's actual interface MAC from inside the container
                       router_mac = self.router.cmd("cat /sys/class/net/router-eth0/address").strip()
                       # Rewrite dst_MAC to Router MAC so kernel processes it and proxy intercepts it
                       # This enables stealth ARP (devices see real MACs) while still intercepting traffic
                       cmd_allow = f"ovs-ofctl add-flow s1 priority=2000,in_port={port_num},dl_src={mac_addr},actions=mod_dl_dst:{router_mac},output:1"
                       subprocess.run(cmd_allow, shell=True)
                       
                       # 2. EGRESS: Router -> Device (return traffic)
                       # Required because explicit output:1 above bypasses MAC learning
                       cmd_egress = f"ovs-ofctl add-flow s1 priority=1500,in_port=1,dl_dst={mac_addr},actions=output:{port_num}"
                       subprocess.run(cmd_egress, shell=True)
                       
                       # 3. DROP spoofed traffic from this port (lower priority than egress)
                       cmd_drop = f"ovs-ofctl add-flow s1 priority=500,in_port={port_num},actions=DROP"
                       subprocess.run(cmd_drop, shell=True)
                       info(f"  ✓ Port Security Active: {port_num} <-> {mac_addr}\n")
        except Exception as e:
             info(f"  ⚠️ Warning: Failed to apply port security: {e}\n")

        # Register device with Blacklist Manager
        info(f"  Registering {device_name} with Blacklist Manager...\n")
        self.router.cmd(f"python3 /usr/local/bin/manage_blacklist.py register {device_name} {mac_addr}")
        
        # Start services for Laptop
        if device_name == "Laptop":
            info(f"  Starting Laptop services (SSH, HTTP, FTP, etc.)...\n")
            device.cmd("/start_services.sh")
            time.sleep(2)  # Give services time to start
            info(f"  ✓ Services started\n")
        
        # Test connectivity
        info(f"  Testing connectivity to router...\n")
        result = device.cmd(f"ping -c 1 -W 2 {ROUTER_IP}")
        if "1 received" in result:
            info(f"  ✓ Router reachable\n")
        else:
            info(f"  ✗ Router not reachable\n")
            
        return True
    
    def test_device_connectivity(self, device_name):
        """
        Test connectivity for a device.
        
        Args:
            device_name: Name of the device to test
        """
        if device_name not in self.devices:
            info(f"*** Error: Device '{device_name}' not found\n")
            return
            
        device = self.devices[device_name]
        
        info(f"\n*** Testing connectivity for {device_name}...\n")
        
        # Test router connectivity
        info(f"  Pinging router ({ROUTER_IP})...\n")
        result = device.cmd(f"ping -c 2 {ROUTER_IP}")
        info(result)
        
        # Test DNS resolution
        info(f"  Testing DNS resolution...\n")
        result = device.cmd("nslookup google.com")
        info(result)
        
        # Test internet connectivity
        info(f"  Testing internet connectivity...\n")
        result = device.cmd("ping -c 2 8.8.8.8")
        info(result)
        
        # Test website access
        info(f"  Testing HTTP access...\n")
        result = device.cmd("curl -I http://www.google.com --max-time 5")
        info(result)
    
    def show_router_logs(self):
        """Display router logs."""
        info("\n*** Router Onboarding Logs:\n")
        result = self.router.cmd("cat /var/log/onboarding.log 2>/dev/null || echo 'No logs yet'")
        info(result)
        
        info("\n*** DNS Query Logs (last 20 lines):\n")
        result = self.router.cmd("tail -20 /var/log/dnsmasq.log 2>/dev/null || echo 'No DNS logs yet'")
        info(result)
    
        info("\n*** Traffic Metadata Logs (last 10 lines):\n")
        result = self.router.cmd("tail -10 /var/log/traffic.log 2>/dev/null || echo 'No traffic data yet'")
        info(result)
        
        info("\n*** Blacklist Encounters (Unified):\n")
        result = self.router.cmd("tail -10 /var/log/blacklist_encounters.log 2>/dev/null || echo 'No encounters yet'")
        info(result)

        info("\n*** Blacklist Encounters (IP - from Kernel):\n")
        # Run dmesg on host because container might be restricted
        dmesg_out = subprocess.getoutput("dmesg | grep '\[IP' | tail -50")
        if dmesg_out:
            info(dmesg_out + "\n")
        else:
            info("No IP blocks yet\n")

    def block_domain(self, device, domain):
        """Block a domain for a specific device."""
        info(f"*** Blocking domain '{domain}' for '{device}'...\n")
        res = self.router.cmd(f"python3 /usr/local/bin/manage_blacklist.py add {device} domain {domain}")
        info(res)
        
    def unblock_domain(self, device, domain):
        """Unblock a domain for a specific device."""
        info(f"*** Unblocking domain '{domain}' for '{device}'...\n")
        res = self.router.cmd(f"python3 /usr/local/bin/manage_blacklist.py remove {device} domain {domain}")
        info(res)

    def block_ip(self, device, ip_addr):
        """Block an IP for a specific device."""
        info(f"*** Blocking IP '{ip_addr}' for '{device}'...\n")
        res = self.router.cmd(f"python3 /usr/local/bin/manage_blacklist.py add {device} ip {ip_addr}")
        info(res)

    def unblock_ip(self, device, ip_addr):
        """Unblock an IP for a specific device."""
        info(f"*** Unblocking IP '{ip_addr}' for '{device}'...\n")
        res = self.router.cmd(f"python3 /usr/local/bin/manage_blacklist.py remove {device} ip {ip_addr}")
        info(res)

    def show_blacklist(self):
        """Show current blacklist configuration."""
        info("*** Current Blacklist Configuration:\n")
        res = self.router.cmd("python3 /usr/local/bin/manage_blacklist.py show")
        info(res)

    def start_pcap_capture(self, filter_expr=None):
        """
        Start PCAP capture on the router (if not already running).
        
        Args:
            filter_expr: Optional BPF filter (e.g., "tcp port 80", "host 10.0.0.10")
        """
        # Check if already running
        check = self.router.cmd("pgrep -f pcap_capture.py")
        if check.strip():
            info("*** PCAP capture is already running\n")
            return
            
        filter_arg = f"-f '{filter_expr}'" if filter_expr else ""
        info(f"*** Starting PCAP capture...\n")
        self.router.cmd(f"python3 /usr/local/bin/pcap_capture.py -o /var/log/pcap {filter_arg} > /var/log/pcap_capture.out 2>&1 &")
        time.sleep(1)
        info("*** PCAP capture started. Files saved to /var/log/pcap/\n")
    
    def stop_pcap_capture(self):
        """Stop PCAP capture on the router."""
        info("*** Stopping PCAP capture...\n")
        self.router.cmd("pkill -f pcap_capture.py")
        time.sleep(1)
        info("*** PCAP capture stopped\n")
        self.list_pcap_files()
    
    def list_pcap_files(self):
        """List all captured PCAP files."""
        info("\n*** PCAP Capture Files:\n")
        result = self.router.cmd("ls -lh /var/log/pcap/*.pcap 2>/dev/null || echo 'No capture files found'")
        info(result)
        
    def merge_pcap_files(self, output_name=None):
        """
        Merge all PCAP files into a single file.
        
        Args:
            output_name: Optional output filename (default: merged_<timestamp>.pcap)
        """
        info("*** Merging PCAP files...\n")
        self.router.cmd("python3 /usr/local/bin/pcap_capture.py --merge -o /var/log/pcap")
        self.list_pcap_files()
    
    def export_pcap(self, local_path="/tmp/pcap_export"):
        """
        Export all PCAP files from router to host filesystem.
        
        Args:
            local_path: Directory on host to save PCAP files
        """
        import os
        os.makedirs(local_path, exist_ok=True)
        
        info(f"*** Exporting PCAP files to {local_path}...\n")
        
        # Get container ID
        container_id = self.router.cmd("cat /etc/hostname").strip()
        
        # Copy files using docker cp (runs on host)
        result = subprocess.getoutput(f"docker cp mn.router:/var/log/pcap/. {local_path}/")
        if result:
            info(result + "\n")
            
        # List exported files
        files = subprocess.getoutput(f"ls -lh {local_path}/*.pcap 2>/dev/null")
        if files:
            info(f"*** Exported files:\n{files}\n")
        else:
            info("*** No PCAP files found to export\n")
    
    def show_pcap_stats(self):
        """Show PCAP capture statistics."""
        info("\n*** PCAP Capture Status:\n")
        
        # Check if running
        pid = self.router.cmd("pgrep -f pcap_capture.py").strip()
        if pid:
            info(f"  Status: Running (PID: {pid})\n")
        else:
            info("  Status: Stopped\n")
            
        # Show log output
        info("\n*** PCAP Capture Log (last 10 lines):\n")
        result = self.router.cmd("tail -10 /var/log/pcap_capture.out 2>/dev/null || echo 'No log file'")
        info(result)
        
        # Show file stats
        self.list_pcap_files()

    def scan_device(self, device_name: str, ports: str = "1-1024", aggressive: bool = False):
        """
        Run VMA (Vulnerability Management Agent) scan on a device.
        
        Args:
            device_name: Name of the device to scan (e.g., 'SmartTV')
            ports: Port range to scan (default: 1-1024)
            aggressive: Enable aggressive scanning with service detection
        """
        if device_name not in self.devices:
            info(f"*** Error: Device '{device_name}' not found\n")
            info(f"*** Available devices: {list(self.devices.keys())}\n")
            return
        
        # Get device IP - check if device is onboarded first
        device = self.devices[device_name]
        
        # Check if eth1 interface exists
        eth1_check = device.cmd("ip link show eth1 2>&1")
        if "does not exist" in eth1_check or "Cannot find device" in eth1_check:
            info(f"*** Error: Device '{device_name}' is not onboarded!\n")
            info(f"*** Please run: net.onboard_device('{device_name}') first\n")
            return
        
        ip_output = device.cmd("ip -4 addr show eth1 | grep -oP 'inet \\K[\\d.]+'").strip()
        if not ip_output:
            info(f"*** Error: Device '{device_name}' has no IP address on eth1\n")
            info(f"*** Device may not have received DHCP. Try re-onboarding.\n")
            return
        
        target_ip = ip_output.split('\n')[0]  # Get first IP
        
        info(f"\n*** Running VMA Scan on {device_name} ({target_ip})...\n")
        info(f"*** Port range: {ports}\n")
        info(f"*** Aggressive mode: {aggressive}\n")
        info(f"*** This may take a few minutes...\n\n")
        
        # Build command
        cmd = f"python3 /usr/local/bin/agents/vma_agent.py {target_ip} -p {ports}"
        if aggressive:
            cmd += " -A"
        
        # Run scan from router
        result = self.router.cmd(cmd)
        info(result)
    
    def scan_ip(self, target_ip: str, ports: str = "1-1024", aggressive: bool = False):
        """
        Run VMA (Vulnerability Management Agent) scan on any IP.
        
        Args:
            target_ip: IP address to scan
            ports: Port range to scan (default: 1-1024)
            aggressive: Enable aggressive scanning with service detection
        """
        info(f"\n*** Running VMA Scan on {target_ip}...\n")
        
        # Build command
        cmd = f"python3 /usr/local/bin/agents/vma_agent.py {target_ip} -p {ports}"
        if aggressive:
            cmd += " -A"
        
        # Run scan from router
        result = self.router.cmd(cmd)
        info(result)
    
    def scan_all_devices(self, ports: str = "1-1024"):
        """
        Run VMA scan on all onboarded devices.
        
        Args:
            ports: Port range to scan (default: 1-1024)
        """
        info("\n*** Scanning all onboarded devices...\n")
        
        for device_name in self.devices:
            device = self.devices[device_name]
            ip_output = device.cmd("ip -4 addr show eth1 | grep -oP 'inet \\K[\\d.]+'").strip()
            if ip_output:
                info(f"\n{'='*60}\n")
                self.scan_device(device_name, ports=ports)
        
        info("\n*** All scans complete!\n")

    def discover_devices(self, from_device):
        """
        Discover other devices on the network from a specific device.
        
        Args:
            from_device: Name of the device to run discovery from
        """
        if from_device not in self.devices:
            info(f"*** Error: Device '{from_device}' not found\n")
            return
            
        device = self.devices[from_device]
        
        info(f"\n*** Running device discovery from {from_device}...\n")
        
        # ARP scan
        info("  ARP table:\n")
        result = device.cmd("arp -a")
        info(result)
        
        # Ping sweep
        info(f"  Scanning network {NETWORK_PREFIX}.0/24...\n")
        for i in [1, 10, 20, 30, 40, 254]:
            ip = f"{NETWORK_PREFIX}.{i}"
            result = device.cmd(f"ping -c 1 -W 1 {ip} > /dev/null 2>&1 && echo '{ip} is alive' || echo '{ip} is down'")
            if "alive" in result:
                info(f"    {result}")
    
    def run_cli(self):
        """Run the Mininet CLI."""
        info("\n*** Running CLI\n")
        info("*** Containernet IoT Security Testbed v%s\n" % VERSION)
        info("*** Type 'help' for available commands\n")
        info("*** Custom commands available via Python:\n")
        info("***   net.onboard_device('SmartTV')\n")
        info("***   net.test_device_connectivity('SmartTV')\n")
        info("***   net.show_router_logs()\n")
        info("***   net.discover_devices('SmartTV')\n")
        info("*** PCAP Capture commands:\n")
        info("***   net.show_pcap_stats()           - Show capture status\n")
        info("***   net.list_pcap_files()           - List captured files\n")
        info("***   net.stop_pcap_capture()         - Stop capture\n")
        info("***   net.start_pcap_capture()        - Start capture\n")
        info("***   net.start_pcap_capture('tcp')   - Start with BPF filter\n")
        info("***   net.merge_pcap_files()          - Merge all pcap files\n")
        info("***   net.export_pcap('/tmp/pcaps')   - Export to host filesystem\n")
        info("*** VMA (Vulnerability Scanner) commands:\n")
        info("***   net.scan_device('SmartTV')      - Scan device for vulnerabilities\n")
        info("***   net.scan_device('SmartTV', aggressive=True) - Aggressive scan\n")
        info("***   net.scan_ip('10.0.0.10')        - Scan any IP address\n")
        info("***   net.scan_all_devices()          - Scan all onboarded devices\n")
        
        
        # Apply OpenFlow Isolation Rules (Smart Switch)
        self.apply_isolation_rules()
        
        # Make the network object available in CLI
        CLI(self.net, script=None)
        
    def apply_isolation_rules(self):
        info("\n*** Applying Transparent LAN Interception (OpenFlow)...\n")
        # STEALTH MODE:
        # 1. ARP passes normally (Priority 100). Devices see real MACs.
        # 2. Router traffic passes normally (Priority 100).
        # 2. Return Traffic (Router -> Switch): NORMAL (Learning Switch)
        # We use NORMAL instead of FLOOD because we have implemented Source MAC Rewriting
        # in the proxy, so the switch learns the correct MACs (Router on Port 1).
        # This prevents duplicates caused by flooding.
        cmd1 = "ovs-ofctl add-flow s1 priority=100,in_port=1,actions=NORMAL"
        info(f"  {cmd1}\n")
        subprocess.run(cmd1, shell=True)
        
        # NAT Egress Rule: Router → NAT (required because MAC learning is bypassed)
        # Get NAT MAC and add explicit forwarding rule
        nat_mac = subprocess.getoutput("cat /sys/class/net/nat0-eth0/address 2>/dev/null").strip()
        if nat_mac:
            cmd_nat = f"ovs-ofctl add-flow s1 priority=1500,in_port=1,dl_dst={nat_mac},actions=output:2"
            info(f"  {cmd_nat}\n")
            subprocess.run(cmd_nat, shell=True)
        
        # Rule 2: Redirect ALL other traffic to Router (Interception Layer)
        # REMOVED: This "Black Hole" rule drops traffic destined for other devices 
        # (e.g. if ARP poisoning loses the race) because our BPF filter rejects non-Router destinations.
        # We rely on ARP Poisoning and NORMAL switching instead.
        # cmd2 = "ovs-ofctl add-flow s1 priority=50,actions=output:1"
        # info(f"  {cmd2}\n")
        # subprocess.run(cmd2, shell=True)
    
    def stop_network(self):
        """Stop and cleanup the network."""
        info("*** Stopping network\n")
        if self.net:
            self.net.stop()


def main():
    """Main function to set up and run the network."""
    setLogLevel('info')
    
    # Create network instance
    net = ContainernetNetwork()
    
    # Store reference globally so it's accessible in CLI
    globals()['net'] = net
    
    try:
        # Build and start network
        net.build_network()
        net.start_network()
        
        # Run interactive CLI
        net.run_cli()
        
    except Exception as e:
        info(f"*** Error: {e}\n")
        import traceback
        traceback.print_exc()
    finally:
        # Cleanup
        net.stop_network()


if __name__ == '__main__':
    main()
