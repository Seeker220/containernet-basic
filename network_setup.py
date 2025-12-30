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
        self.drspa_monitor_proc = None  # Background DRSPA monitor process
        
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
        
        # DRSPA (Device Risk Scoring & Protection Agent) methods
        self.net.drspa_dashboard = self.drspa_dashboard
        self.net.drspa_risk = self.drspa_risk
        self.net.drspa_monitor = self.drspa_monitor
        self.net.drspa_start_background = self.drspa_start_background
        self.net.drspa_stop_monitor = self.drspa_stop_monitor
        self.net.drspa_status = self.drspa_status
        self.net.drspa_interfaces = self.drspa_interfaces
        self.net.drspa_exploits = self.drspa_exploits
        self.net.drspa_import_scan = self.drspa_import_scan
        self.net.full_security_scan = self.full_security_scan

        # NDA (Network Discovery Agent) methods
        self.net.nda_start = self.nda_start
        self.net.nda_dashboard = self.nda_dashboard
        self.net.nda_stop = self.nda_stop

        # TMPA (Traffic Monitoring & Profiling Agent) methods
        self.net.tmpa_capture = self.tmpa_capture
        self.net.tmpa_monitor = self.tmpa_monitor
        self.net.tmpa_stop = self.tmpa_stop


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
        
        info("  Starting DRSPA Traffic Monitor (Background)...\n")
        self.router.cmd("nohup python3 /usr/local/bin/agents/drspa_agent.py monitor -i router-eth0 -d 0 > /tmp/drspa_monitor.log 2>&1 &")
        time.sleep(1)
        pid = self.router.cmd("pgrep -f 'drspa_agent.py monitor'").strip()
        if pid:
            self.drspa_monitor_proc = pid
            info(f"    DRSPA monitor started (PID: {pid})\n")
        else:
            info("    Warning: DRSPA monitor failed to start\n")
        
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

    # ==================== DRSPA Methods ====================
    
    def drspa_dashboard(self):
        """
        Show DRSPA dashboard with device risk overview.
        """
        info("\n*** DRSPA Dashboard\n")
        result = self.router.cmd("python3 /usr/local/bin/agents/drspa_agent.py dashboard")
        info(result)
    
    def drspa_risk(self, device_name: str):
        """
        Show risk assessment for a specific device.
        
        Args:
            device_name: Name of the device (e.g., 'SmartTV')
        """
        if device_name not in self.devices:
            info(f"*** Error: Device '{device_name}' not found\n")
            return
        
        # Use device name as ID
        device_id = device_name.lower()
        
        info(f"\n*** Getting risk assessment for {device_name}...\n")
        result = self.router.cmd(f"python3 /usr/local/bin/agents/drspa_agent.py risk {device_id}")
        info(result)
    
    def _get_router_interface(self) -> str:
        """
        Auto-detect the correct network interface on the router.
        Returns the first interface that's not 'lo'.
        """
        # Default to router-eth0 (most common in Containernet)
        return 'router-eth0'
    
    def drspa_interfaces(self):
        """
        List available network interfaces on the router.
        """
        info("\n*** Network interfaces on router:\n")
        result = self.router.cmd("ip -o link show | awk -F': ' '{print $2}' | sed 's/@.*//'")
        info(result)
        info("\n*** Interface details:\n")
        result = self.router.cmd("ip addr show")
        info(result)
    
    def drspa_monitor(self, duration: int = 60, interface: str = None):
        """
        Start traffic monitoring for exploit detection (blocking, for specified duration).
        
        Args:
            duration: Monitoring duration in seconds (default: 60)
            interface: Network interface to monitor (auto-detected if not specified)
        """
        if interface is None:
            interface = self._get_router_interface()
        info(f"\n*** Starting traffic monitor for {duration} seconds on {interface}...\n")
        result = self.router.cmd(f"python3 /usr/local/bin/agents/drspa_agent.py monitor -i {interface} -d {duration}")
        info(result)
    
    def drspa_start_background(self, interface: str = None):
        """
        Start continuous background traffic monitoring.
        Monitor runs until drspa_stop_monitor() is called.
        
        Args:
            interface: Network interface to monitor (auto-detected if not specified)
        """
        if self.drspa_monitor_proc is not None:
            info("\n*** Background monitor already running! Use drspa_stop_monitor() first.\n")
            return
        
        if interface is None:
            interface = self._get_router_interface()
        
        info(f"\n*** Starting background traffic monitor on {interface}...\n")
        
        # Start the monitor in background using popen (non-blocking)
        # Use nohup and redirect output to a log file
        cmd = f"nohup python3 /usr/local/bin/agents/drspa_agent.py monitor -i {interface} -d 0 > /tmp/drspa_monitor.log 2>&1 &"
        self.router.cmd(cmd)
        
        # Get the PID of the background process
        pid = self.router.cmd("pgrep -f 'drspa_agent.py monitor'").strip()
        if pid:
            self.drspa_monitor_proc = pid
            info(f"*** Background monitor started (PID: {pid})\n")
            info("*** Traffic events will be logged to database automatically.\n")
            info("*** Use drspa_status() to check monitor status.\n")
            info("*** Use drspa_stop_monitor() to stop.\n")
        else:
            info("*** Failed to start background monitor!\n")
    
    def drspa_status(self):
        """
        Check status of background DRSPA monitor.
        """
        pid = self.router.cmd("pgrep -f 'drspa_agent.py monitor'").strip()
        
        if pid:
            info(f"\n*** DRSPA Background Monitor: RUNNING (PID: {pid})\n")
            # Show recent log entries
            info("\n*** Recent log entries:\n")
            log = self.router.cmd("tail -20 /tmp/drspa_monitor.log 2>/dev/null || echo 'No log file yet'")
            info(log + "\n")
            
            # Show stats from database
            info("\n*** Traffic Stats from Database:\n")
            result = self.router.cmd("python3 /usr/local/bin/agents/drspa_agent.py stats")
            info(result)
        else:
            self.drspa_monitor_proc = None
            info("\n*** DRSPA Background Monitor: NOT RUNNING\n")
            info("*** Use drspa_start_background() to start monitoring.\n")
    
    def drspa_stop_monitor(self):
        """Stop background traffic monitoring."""
        info("\n*** Stopping traffic monitor...\n")
        self.router.cmd("pkill -f 'drspa_agent.py monitor'")
        self.drspa_monitor_proc = None
        info("*** Monitor stopped\n")
        
        # Show final summary
        info("\n*** Final Traffic Summary:\n")
        result = self.router.cmd("python3 /usr/local/bin/agents/drspa_agent.py stats")
        info(result)
    
    def drspa_exploits(self, device_name: str = None):
        """
        Show exploit attempts for a device, or all devices if not specified.
        
        Args:
            device_name: Name of the device (optional - shows all if not specified)
        """
        if device_name:
            device_id = device_name.lower() if device_name in self.devices else device_name
            info(f"\n*** Exploit attempts for {device_name}:\n")
            result = self.router.cmd(f"python3 /usr/local/bin/agents/drspa_agent.py exploits {device_id}")
        else:
            info("\n*** All exploit attempts:\n")
            result = self.router.cmd("python3 /usr/local/bin/agents/drspa_agent.py exploits")
        info(result)
    
    def drspa_register_device(self, device_name: str):
        """
        Register a device with DRSPA for monitoring.
        Called automatically during onboarding.
        
        Args:
            device_name: Name of the device
        """
        if device_name not in self.devices:
            info(f"*** Error: Device '{device_name}' not found\n")
            return
        
        device = self.devices[device_name]
        device_id = device_name.lower()
        
        # Get device IP
        ip_output = device.cmd("ip -4 addr show eth1 | grep -oP 'inet \\K[\\d.]+'").strip()
        if not ip_output:
            info(f"*** Error: Device '{device_name}' has no IP address\n")
            return
        
        ip = ip_output.split('\n')[0]
        
        # Get MAC address
        mac = device.cmd("cat /sys/class/net/eth1/address 2>/dev/null").strip()
        
        info(f"*** Registering {device_name} with DRSPA...\n")
        result = self.router.cmd(f"python3 /usr/local/bin/agents/drspa_agent.py register {device_id} {device_name} {ip}")
        info(result)
    
    def drspa_import_scan(self, device_name: str, scan_file: str):
        """
        Import VMA scan results into DRSPA.
        
        Args:
            device_name: Name of the device
            scan_file: Path to JSON scan results file
        """
        if device_name not in self.devices:
            info(f"*** Error: Device '{device_name}' not found\n")
            return
        
        device_id = device_name.lower()
        info(f"\n*** Importing scan results for {device_name}...\n")
        result = self.router.cmd(f"python3 /usr/local/bin/agents/drspa_agent.py import {device_id} {scan_file}")
        info(result)
    
    def full_security_scan(self, device_name: str, ports: str = "1-1024"):
        """
        Run full security scan: VMA scan + import to DRSPA + risk assessment.
        
        Args:
            device_name: Name of the device
            ports: Port range to scan
        """
        if device_name not in self.devices:
            info(f"*** Error: Device '{device_name}' not found\n")
            return
        
        device = self.devices[device_name]
        device_id = device_name.lower()
        
        # Check if device is onboarded
        eth1_check = device.cmd("ip link show eth1 2>&1")
        if "does not exist" in eth1_check:
            info(f"*** Error: Device '{device_name}' is not onboarded!\n")
            info(f"*** Please run: net.onboard_device('{device_name}') first\n")
            return
        
        # Get device IP
        ip_output = device.cmd("ip -4 addr show eth1 | grep -oP 'inet \\K[\\d.]+'").strip()
        if not ip_output:
            info(f"*** Error: Device '{device_name}' has no IP address\n")
            return
        
        target_ip = ip_output.split('\n')[0]
        
        info(f"\n{'='*60}\n")
        info(f"*** FULL SECURITY SCAN: {device_name} ({target_ip})\n")
        info(f"{'='*60}\n")
        
        # Step 1: Register device with DRSPA
        info("\n[1/4] Registering device with DRSPA...\n")
        mac = device.cmd("cat /sys/class/net/eth1/address 2>/dev/null").strip()
        self.router.cmd(f"python3 /usr/local/bin/agents/drspa_agent.py register {device_id} {device_name} {target_ip}")
        
        # Step 2: Run VMA scan and save results
        info("\n[2/4] Running vulnerability scan...\n")
        scan_output = f"/tmp/{device_id}_scan.json"
        vma_cmd = f"python3 /usr/local/bin/agents/vma_agent.py {target_ip} -p {ports} -A -o {scan_output}"
        result = self.router.cmd(vma_cmd)
        info(result)
        
        # Step 3: Import results to DRSPA
        info("\n[3/4] Importing scan results to DRSPA...\n")
        self.router.cmd(f"python3 /usr/local/bin/agents/drspa_agent.py import {device_id} {scan_output}")
        
        # Step 4: Show risk assessment
        info("\n[4/4] Calculating risk score...\n")
        risk_result = self.router.cmd(f"python3 /usr/local/bin/agents/drspa_agent.py risk {device_id}")
        info(risk_result)
        
        info(f"\n{'='*60}\n")
        info(f"*** FULL SECURITY SCAN COMPLETE: {device_name}\n")
        info(f"{'='*60}\n")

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
    
    # ==================== NDA Methods ====================

    def nda_start(self, interface: str = None):
        """
        Start the Network Discovery Agent (NDA).
        """
        if interface is None:
            interface = self._get_router_interface()
        
        info(f"\n*** Starting Network Discovery Agent (NDA) on {interface}...\n")
        
        # Check if already running
        pid = self.router.cmd("pgrep -f 'network_discovery_agent/agent.py'").strip()
        if pid:
            info(f"*** NDA is already running (PID: {pid})\n")
            return

        cmd = f"nohup python3 /usr/local/bin/agents/network_discovery_agent/agent.py > /var/log/nda.log 2>&1 &"
        
        # Need to ensure we are in the correct directory for pickle loading?
        # The agent.py loads 'rf_model.pkl' from current dir. 
        # So we must cd into the directory first.
        full_cmd = f"cd /usr/local/bin/agents/network_discovery_agent && {cmd}"
        
        self.router.cmd(full_cmd)
        time.sleep(2)
        
        pid = self.router.cmd("pgrep -f 'network_discovery_agent/agent.py'").strip()
        if pid:
            info(f"*** NDA started successfully (PID: {pid})\n")
            info("*** Use nda_dashboard() to view discovered devices.\n")
        else:
            info("*** Failed to start NDA. Check /var/log/nda.log\n")

    def nda_dashboard(self):
        """
        Show NDA Device Inventory.
        """
        info("\n*** NDA Device Inventory:\n")
        # Read the JSON file we modified the agent to dump
        result = self.router.cmd("cat /var/log/nda_inventory.json 2>/dev/null || echo 'No inventory data yet'")
        info(result)
        
    def nda_stop(self):
        """Stop the Network Discovery Agent."""
        info("\n*** Stopping NDA...\n")
        self.router.cmd("pkill -f 'network_discovery_agent/agent.py'")
        info("*** NDA stopped\n")

    # ==================== TMPA Methods ====================
    
    def tmpa_capture(self, target_ip: str, samples: int = 1000, epochs: int = 50):
        """
        Run TMPA in Training Mode (Data Collection).
        
        Args:
            target_ip: IP of the device to learn from.
            samples: Number of packets to collect.
            epochs: Number of training epochs.
        """
        info(f"\n*** Starting TMPA Training for {target_ip}...\n")
        info(f"*** Samples: {samples}, Epochs: {epochs}\n")
        info("*** Please generate normal traffic on the device now!\n")
        
        interface = self._get_router_interface()
        model_dir = "/var/lib/security_agents/models/tmpa"
        
        # Run in background but follow log
        cmd = (f"cd /usr/local/bin/agents && "
               f"nohup python3 -m traffic_monitoring_agent.main_agent train "
               f"--interface {interface} --target-ip {target_ip} "
               f"--train-samples {samples} --epochs {epochs} "
               f"--model-dir {model_dir} > /var/log/tmpa_train.log 2>&1 &")
        
        self.router.cmd(cmd)
        
        time.sleep(1)
        pid = self.router.cmd("pgrep -f 'traffic_monitoring_agent.main_agent train'").strip()
        
        if pid:
            info(f"*** Training started (PID: {pid})\n")
            info(f"*** Logs: /var/log/tmpa_train.log\n")
            info(f"*** Monitor progress with: router.cmd('tail -f /var/log/tmpa_train.log')\n")
        else:
            info("*** Failed to start training. Check /var/log/tmpa_train.log\n")

    def tmpa_monitor(self, target_ip: str, threshold: float = 0.05):
        """
        Start TMPA in Monitoring Mode (Real-time Detection).
        """
        info(f"\n*** Starting TMPA Monitor for {target_ip} (Threshold: {threshold})...\n")
        
        interface = self._get_router_interface()
        model_dir = "/var/lib/security_agents/models/tmpa"
        
        cmd = (f"cd /usr/local/bin/agents && "
               f"nohup python3 -m traffic_monitoring_agent.main_agent monitor "
               f"--interface {interface} --target-ip {target_ip} "
               f"--model-dir {model_dir} --threshold {threshold} "
               f"--verbose > /var/log/tmpa_monitor_{target_ip}.log 2>&1 &")
               
        self.router.cmd(cmd)
        time.sleep(1)
        
        pid = self.router.cmd("pgrep -f 'traffic_monitoring_agent.main_agent monitor'").strip()
        
        if pid:
             info(f"*** Monitoring started (PID: {pid})\n")
             info(f"*** Logs: /var/log/tmpa_monitor_{target_ip}.log\n")
        else:
             info(f"*** Failed to start monitor. Check logs.\n")
             
    def tmpa_stop(self):
        """Stop all TMPA processes."""
        info("\n*** Stopping TMPA processes...\n")
        self.router.cmd("pkill -f 'traffic_monitoring_agent.main_agent'")
        info("*** TMPA stopped\n")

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
        info("*** DRSPA (Risk Scoring Agent) commands:\n")
        info("***   net.full_security_scan('Laptop')        - Full scan + risk score\n")
        info("***   net.drspa_dashboard()                   - Show risk dashboard\n")
        info("***   net.drspa_risk('SmartTV')               - Show device risk\n")
        info("***   net.drspa_start_background()            - Start continuous monitoring\n")
        info("***   net.drspa_status()                      - Check monitor status\n")
        info("***   net.drspa_stop_monitor()                - Stop background monitor\n")
        info("***   net.drspa_monitor(60)                   - Monitor traffic 60s (blocking)\n")
        info("***   net.drspa_monitor(60)                   - Monitor traffic 60s (blocking)\n")
        info("***   net.drspa_exploits('SmartTV')           - Show exploit attempts\n")
        info("*** NDA (Network Discovery Agent) commands:\n")
        info("***   net.nda_start()                         - Start Discovery Agent\n")
        info("***   net.nda_dashboard()                     - Show Discovered Devices\n")
        info("***   net.nda_stop()                          - Stop Discovery Agent\n")
        info("*** TMPA (Traffic Monitoring) commands:\n")
        info("***   net.tmpa_capture('10.0.0.10')           - Start Training (Data Collection)\n")
        info("***   net.tmpa_monitor('10.0.0.10')           - Start Real-time Monitoring\n")
        info("***   net.tmpa_stop()                         - Stop Traffic Monitoring\n")
        
        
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
