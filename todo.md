1. Environment & Infrastructure:

Initialize a Containernet instance using a Controller and a virtual switch s1.

Intelligent Router: Create a Docker container named router (IP: 10.0.0.1/24). It must act as the default gateway.

IoT Fleet: Define four Docker containers: SmartTV, Bulb, Fridge, and PC. Use an ubuntu:trusty or alpine image that includes iproute2, iputils-ping, curl, and net-tools.

NAT Bridge: Implement net.addNAT().configDefault() to bridge this virtual network to the host machine's physical WAN.

2. Dynamic Onboarding (Runtime Logic):

The IoT containers must be initialized at the start of the script but NOT linked to the switch.

Write a Python function onboard_device(device_name) that:

Links the container to the switch s1 while the network is running.

Manually sets the container's IP (e.g., 10.0.0.x).

Configures the container's default gateway to point to the router (10.0.0.1).

Updates the container's /etc/resolv.conf to use 8.8.8.8 (or the router's IP) for DNS.

3. Router Services & Logic:

NAT Masquerading: The router container must execute iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE and sysctl -w net.ipv4.ip_forward=1 to allow external internet access for the devices.

Intelligent Logging: Run a background Python thread on the router using Scapy. It must sniff for DHCP and ARP packets to log MAC Address, Hostname, and Timestamp to /var/log/onboarding.log.

DNS Forwarding: Run dnsmasq inside the router container to handle local DNS queries.
