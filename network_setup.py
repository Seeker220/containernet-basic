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
    "PC": f"{NETWORK_PREFIX}.40"
}

# Custom MAC addresses for vendor identification (OUI)
DEVICE_MACS = {
    "SmartTV": "bc:e1:43:00:00:10",  # Apple Inc. (Apple TV)
    "Bulb": "24:0a:c4:00:00:20",     # Espressif (IoT)
    "Fridge": "00:01:02:03:04:05",   # Generic
    "PC": "00:1b:63:00:00:40"        # Apple Inc.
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

    def start_network(self):
        """Start the network."""
        info("*** Starting network\n")
        self.net.start()
        
        info("*** Configuring router\n")
        self._configure_router()
        
        info("\n*** Network is ready!\n")
        info("*** Router IP: %s\n" % ROUTER_IP)
        info("*** Available devices: %s\n" % list(self.devices.keys()))
        info("*** Use onboard_device('<device_name>') to connect a device\n")
        
    def _configure_router(self):
        """Configure the router with NAT, DNS, and logging."""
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
        info("*** Type 'help' for available commands\n")
        info("*** Custom commands available via Python:\n")
        info("***   net.onboard_device('SmartTV')\n")
        info("***   net.test_device_connectivity('SmartTV')\n")
        info("***   net.show_router_logs()\n")
        info("***   net.discover_devices('SmartTV')\n")
        
        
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
