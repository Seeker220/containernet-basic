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
        info("  Setting up NAT and IP forwarding...\n")
        self.router.cmd("/usr/local/bin/setup_nat.sh")
        
        info("  Starting dnsmasq for DNS forwarding...\n")
        self.router.cmd("dnsmasq")
        
        info("  Starting packet logger in background...\n")
        self.router.cmd("python3 /usr/local/bin/packet_logger.py > /var/log/packet_logger.out 2>&1 &")
        
        time.sleep(2)
        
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
        
        # Check if already connected
        result = device.cmd("ip addr show eth0 2>/dev/null | grep 'inet ' | wc -l")
        if result.strip() != "0":
            info(f"*** {device_name} is already onboarded\n")
            return True
        
        # Add link to switch
        info(f"  Linking {device_name} to switch...\n")
        self.net.addLink(device, self.switch)
        
        # Wait for interface to come up
        time.sleep(1)
        
        # Configure IP address
        info(f"  Setting IP address to {device_ip}/{CIDR}...\n")
        device.cmd(f"ip addr flush dev eth0")
        device.cmd(f"ip addr add {device_ip}/{CIDR} dev eth0")
        device.cmd(f"ip link set eth0 up")
        
        # Set default gateway to router
        info(f"  Setting default gateway to {ROUTER_IP}...\n")
        device.cmd(f"ip route add default via {ROUTER_IP}")
        
        # Configure DNS
        info(f"  Configuring DNS...\n")
        device.cmd(f"echo 'nameserver {ROUTER_IP}' > /etc/resolv.conf")
        device.cmd(f"echo 'nameserver 8.8.8.8' >> /etc/resolv.conf")
        
        # Send ARP announcement
        info(f"  Announcing presence on network...\n")
        device.cmd(f"arping -c 2 -I eth0 {ROUTER_IP} > /dev/null 2>&1 &")
        
        time.sleep(1)
        
        info(f"*** {device_name} onboarded successfully!\n")
        info(f"    IP: {device_ip}\n")
        info(f"    Gateway: {ROUTER_IP}\n")
        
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
        
        # Make the network object available in CLI
        CLI(self.net, script=None)
    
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
        
        # Example: Auto-onboard one device for demonstration
        info("\n*** Auto-onboarding SmartTV for demonstration...\n")
        net.onboard_device("SmartTV")
        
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
