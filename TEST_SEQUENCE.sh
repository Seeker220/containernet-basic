#!/bin/bash
# Example test sequence for the Containernet network
# This script documents the testing procedure but cannot run automatically
# as it requires interactive Mininet CLI

cat << 'EOF'
=============================================================================
CONTAINERNET NETWORK TESTING SEQUENCE
=============================================================================

This document shows the complete testing procedure for the Containernet setup.
These commands should be run interactively after starting the network.

=============================================================================
STEP 1: START THE NETWORK
=============================================================================

On your host system with Containernet installed:

    sudo python3 network_setup.py

Expected output:
    *** Creating Containernet network
    *** Adding controller
    *** Adding switch
    *** Building router Docker image
    *** Building IoT device Docker image
    *** Adding router container
    *** Linking router to switch
    *** Adding IoT device containers (not connected)
    *** Adding NAT for internet connectivity
    *** Starting network
    *** Configuring router
    *** Auto-onboarding SmartTV for demonstration...
    *** SmartTV onboarded successfully!
    *** Running CLI

=============================================================================
STEP 2: VERIFY INITIAL STATE
=============================================================================

In the Mininet CLI:

    mininet> nodes
    Expected: router, SmartTV, Bulb, Fridge, PC, s1, c0, nat0

    mininet> net
    Expected: Shows network connections, router and SmartTV connected to s1

    mininet> links
    Expected: Shows links between nodes

=============================================================================
STEP 3: TEST AUTO-ONBOARDED DEVICE (SmartTV)
=============================================================================

Test 3.1: Check SmartTV IP configuration
    mininet> SmartTV ifconfig eth0
    Expected: IP address 10.0.0.10/24

Test 3.2: Check SmartTV routing
    mininet> SmartTV ip route
    Expected: default via 10.0.0.1 dev eth0

Test 3.3: Ping router from SmartTV
    mininet> SmartTV ping -c 3 10.0.0.1
    Expected: 3 packets transmitted, 3 received, 0% packet loss

Test 3.4: Ping internet from SmartTV
    mininet> SmartTV ping -c 3 8.8.8.8
    Expected: 3 packets transmitted, 3 received, 0% packet loss

Test 3.5: Test DNS resolution from SmartTV
    mininet> SmartTV ping -c 3 google.com
    Expected: Successfully resolves and pings google.com

Test 3.6: Test HTTP access from SmartTV
    mininet> SmartTV curl -I http://www.google.com
    Expected: HTTP/1.1 200 OK or 301/302 redirect

=============================================================================
STEP 4: DYNAMIC ONBOARDING - BULB
=============================================================================

Test 4.1: Onboard Bulb device
    mininet> py net.onboard_device('Bulb')
    Expected: 
        *** Onboarding Bulb...
        *** Bulb onboarded successfully!
        IP: 10.0.0.20

Test 4.2: Check Bulb connectivity to router
    mininet> Bulb ping -c 3 10.0.0.1
    Expected: 3 packets transmitted, 3 received, 0% packet loss

Test 4.3: Check Bulb internet connectivity
    mininet> Bulb ping -c 3 8.8.8.8
    Expected: 3 packets transmitted, 3 received, 0% packet loss

Test 4.4: Test DNS from Bulb
    mininet> Bulb nslookup google.com
    Expected: Successfully resolves to IP addresses

=============================================================================
STEP 5: DYNAMIC ONBOARDING - FRIDGE
=============================================================================

Test 5.1: Onboard Fridge device
    mininet> py net.onboard_device('Fridge')
    Expected: Fridge onboarded successfully at 10.0.0.30

Test 5.2: Test Fridge connectivity
    mininet> Fridge ping -c 3 10.0.0.1
    Expected: 3 packets transmitted, 3 received, 0% packet loss

=============================================================================
STEP 6: DYNAMIC ONBOARDING - PC
=============================================================================

Test 6.1: Onboard PC device
    mininet> py net.onboard_device('PC')
    Expected: PC onboarded successfully at 10.0.0.40

Test 6.2: Test PC connectivity
    mininet> PC ping -c 3 10.0.0.1
    Expected: 3 packets transmitted, 3 received, 0% packet loss

=============================================================================
STEP 7: INTER-DEVICE COMMUNICATION
=============================================================================

Test 7.1: SmartTV to Bulb
    mininet> SmartTV ping -c 3 10.0.0.20
    Expected: 3 packets transmitted, 3 received, 0% packet loss

Test 7.2: Bulb to Fridge
    mininet> Bulb ping -c 3 10.0.0.30
    Expected: 3 packets transmitted, 3 received, 0% packet loss

Test 7.3: Fridge to PC
    mininet> Fridge ping -c 3 10.0.0.40
    Expected: 3 packets transmitted, 3 received, 0% packet loss

Test 7.4: PC to SmartTV
    mininet> PC ping -c 3 10.0.0.10
    Expected: 3 packets transmitted, 3 received, 0% packet loss

=============================================================================
STEP 8: DEVICE DISCOVERY
=============================================================================

Test 8.1: View ARP table from SmartTV
    mininet> SmartTV arp -a
    Expected: Shows router and other onboarded devices

Test 8.2: Run automated discovery from PC
    mininet> py net.discover_devices('PC')
    Expected: Shows all alive devices on the network

Test 8.3: Manual network scan from Fridge
    mininet> Fridge for i in 1 10 20 30 40 254; do ping -c 1 -W 1 10.0.0.$i 2>&1 | grep -q "64 bytes" && echo "10.0.0.$i is alive"; done
    Expected: Lists all alive IPs (router and onboarded devices)

=============================================================================
STEP 9: ROUTER LOGS VERIFICATION
=============================================================================

Test 9.1: View onboarding logs
    mininet> py net.show_router_logs()
    Expected: Shows ARP requests from all onboarded devices with timestamps

Test 9.2: View DNS logs
    mininet> router tail -20 /var/log/dnsmasq.log
    Expected: Shows DNS queries from devices

Test 9.3: Check packet logger is running
    mininet> router ps aux | grep packet_logger
    Expected: Shows python3 packet_logger.py process running

=============================================================================
STEP 10: ROUTER FUNCTIONALITY VERIFICATION
=============================================================================

Test 10.1: Verify IP forwarding enabled
    mininet> router sysctl net.ipv4.ip_forward
    Expected: net.ipv4.ip_forward = 1

Test 10.2: Verify NAT rules
    mininet> router iptables -t nat -L -v
    Expected: Shows MASQUERADE rule in POSTROUTING chain

Test 10.3: Verify DNS server running
    mininet> router ps aux | grep dnsmasq
    Expected: Shows dnsmasq process running

Test 10.4: Test DNS from router itself
    mininet> router nslookup google.com
    Expected: Successfully resolves

=============================================================================
STEP 11: ADVANCED TESTING
=============================================================================

Test 11.1: Use automated test function
    mininet> py net.test_device_connectivity('SmartTV')
    Expected: Runs comprehensive connectivity tests automatically

Test 11.2: Open terminal to router
    mininet> xterm router
    In xterm: tcpdump -i eth0 -n
    Expected: Shows live traffic monitoring

Test 11.3: Open terminal to SmartTV
    mininet> xterm SmartTV
    In xterm: curl http://ipinfo.io/ip
    Expected: Shows public IP address

Test 11.4: Test large file download
    mininet> PC curl -o /tmp/test.zip http://speedtest.tele2.net/1MB.zip
    Expected: Downloads file successfully

=============================================================================
STEP 12: STRESS TESTING
=============================================================================

Test 12.1: Simultaneous pings from all devices
    mininet> SmartTV ping -c 100 8.8.8.8 &
    mininet> Bulb ping -c 100 8.8.8.8 &
    mininet> Fridge ping -c 100 8.8.8.8 &
    mininet> PC ping -c 100 8.8.8.8 &
    Expected: All complete with 0% packet loss

Test 12.2: Multiple DNS queries
    mininet> for i in {1..10}; do SmartTV nslookup google.com; done
    Expected: All resolve successfully

=============================================================================
STEP 13: FAILURE RECOVERY TESTING
=============================================================================

Test 13.1: Remove and re-add device IP
    mininet> SmartTV ip addr del 10.0.0.10/24 dev eth0
    mininet> SmartTV ip addr add 10.0.0.10/24 dev eth0
    mininet> SmartTV ping -c 3 10.0.0.1
    Expected: Successfully pings after re-adding IP

Test 13.2: Remove and re-add default route
    mininet> Bulb ip route del default
    mininet> Bulb ip route add default via 10.0.0.1
    mininet> Bulb ping -c 3 8.8.8.8
    Expected: Successfully pings internet after restoring route

=============================================================================
STEP 14: LOGGING VERIFICATION
=============================================================================

Test 14.1: Generate ARP traffic and check logs
    mininet> SmartTV arping -c 5 10.0.0.1
    mininet> router cat /var/log/onboarding.log | tail -10
    Expected: Shows new ARP request entries with timestamps

Test 14.2: Generate DNS queries and check logs
    mininet> Bulb nslookup github.com
    mininet> Bulb nslookup stackoverflow.com
    mininet> router tail -5 /var/log/dnsmasq.log
    Expected: Shows DNS queries for github.com and stackoverflow.com

=============================================================================
STEP 15: CLEANUP AND EXIT
=============================================================================

Test 15.1: Exit cleanly
    mininet> exit
    Expected: Network stops cleanly

Test 15.2: Verify cleanup
    On host: sudo mn -c
    Expected: Cleans up any remaining Mininet/Docker artifacts

=============================================================================
SUCCESS CRITERIA
=============================================================================

✅ All devices can be dynamically onboarded
✅ All devices can reach the router (10.0.0.1)
✅ All devices can access the internet
✅ DNS resolution works from all devices
✅ Devices can communicate with each other
✅ Device discovery works (ARP, ping sweep)
✅ Router logs show ARP/DHCP activity
✅ NAT is working (iptables rules present)
✅ DNS forwarding is working (dnsmasq running)
✅ Packet logger is running and logging

=============================================================================
TROUBLESHOOTING REFERENCE
=============================================================================

If internet access fails:
    - Check: router iptables -t nat -L
    - Check: router sysctl net.ipv4.ip_forward
    - Verify host has internet: ping 8.8.8.8 (from host)

If DNS fails:
    - Check: router ps aux | grep dnsmasq
    - Restart: router killall dnsmasq && router dnsmasq
    - Check resolv.conf: SmartTV cat /etc/resolv.conf

If device onboarding fails:
    - Check links: mininet> links
    - Manual config: device ip addr add 10.0.0.X/24 dev eth0

=============================================================================
END OF TEST SEQUENCE
=============================================================================
EOF
