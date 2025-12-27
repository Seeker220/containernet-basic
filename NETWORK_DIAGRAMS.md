# Network Topology Diagram

## Physical Network Topology

```
┌─────────────────────────────────────────────────────────────────────┐
│                          Host System                                 │
│                                                                       │
│  ┌────────────────────────────────────────────────────────────────┐ │
│  │                    Containernet Environment                     │ │
│  │                                                                  │ │
│  │  ┌──────────────┐                                               │ │
│  │  │  Controller  │                                               │ │
│  │  │     (c0)     │                                               │ │
│  │  └──────┬───────┘                                               │ │
│  │         │                                                        │ │
│  │         │                                                        │ │
│  │  ┌──────▼────────────────────────────────────────────────────┐ │ │
│  │  │                    Switch (s1)                             │ │ │
│  │  └──┬────┬────┬────┬────┬────┬───────────────────────────────┘ │ │
│  │     │    │    │    │    │    │                                  │ │
│  │     │    │    │    │    │    │                                  │ │
│  │  ┌──▼──┐ │    │    │    │    │                                  │ │
│  │  │NAT  │ │    │    │    │    │                                  │ │
│  │  │10.0 │ │    │    │    │    │                                  │ │
│  │  │0.254│ │    │    │    │    │                                  │ │
│  │  └──┬──┘ │    │    │    │    │                                  │ │
│  │     │    │    │    │    │    │                                  │ │
│  └─────┼────┼────┼────┼────┼────┼──────────────────────────────────┘ │
│        │    │    │    │    │    │                                    │
│   ┌────▼────┼────┼────┼────┼────┼──────┐  Internet Access           │
│   │    ▲    │    │    │    │    │      │  via Host WAN              │
│   │  to │   │    │    │    │    │      │                            │
│   │  WAN│   │    │    │    │    │      │                            │
│   └────┬────┼────┼────┼────┼────┼──────┘                            │
│        │    │    │    │    │    │                                    │
└────────┼────┼────┼────┼────┼────┼────────────────────────────────────┘
         │    │    │    │    │    │
      Docker  │    │    │    │    │
      Bridge  │    │    │    │    │
         │    │    │    │    │    │
    ┌────▼────▼────▼────▼────▼────▼─────┐
    │                                     │
    │        Docker Containers            │
    │                                     │
    │  ┌─────────────────────────────┐   │
    │  │       Router Container      │   │
    │  │      IP: 10.0.0.1/24        │   │
    │  │                             │   │
    │  │  Services:                  │   │
    │  │  • NAT (iptables)           │   │
    │  │  • DNS (dnsmasq)            │   │
    │  │  • Packet Logger (Scapy)    │   │
    │  │  • IP Forwarding            │   │
    │  └─────────────────────────────┘   │
    │                                     │
    │  ┌────────────┐  ┌────────────┐    │
    │  │  SmartTV   │  │    Bulb    │    │
    │  │ 10.0.0.10  │  │ 10.0.0.20  │    │
    │  │            │  │            │    │
    │  │ [Not       │  │ [Not       │    │
    │  │ Connected  │  │ Connected  │    │
    │  │ Initially] │  │ Initially] │    │
    │  └────────────┘  └────────────┘    │
    │                                     │
    │  ┌────────────┐  ┌────────────┐    │
    │  │  Fridge    │  │     PC     │    │
    │  │ 10.0.0.30  │  │ 10.0.0.40  │    │
    │  │            │  │            │    │
    │  │ [Not       │  │ [Not       │    │
    │  │ Connected  │  │ Connected  │    │
    │  │ Initially] │  │ Initially] │    │
    │  └────────────┘  └────────────┘    │
    │                                     │
    └─────────────────────────────────────┘
```

## Logical Network Flow (After Onboarding)

```
┌─────────────────────────────────────────────────────────────────┐
│                         Internet                                 │
└────────────────────────▲────────────────────────────────────────┘
                         │
                         │ NAT Translation
                         │
┌────────────────────────┴────────────────────────────────────────┐
│                    Host WAN Interface                            │
└────────────────────────▲────────────────────────────────────────┘
                         │
                    ┌────┴────┐
                    │   NAT   │  NAT Bridge
                    │ Bridge  │  10.0.0.254
                    │ (nat0)  │
                    └────▲────┘
                         │
                         │
                ┌────────┴────────┐
                │   Switch (s1)   │  OpenFlow Switch
                └────────▲────────┘
                         │
            ┌────────────┼────────────┐
            │            │            │
      ┌─────▼─────┐      │      ┌────▼──────────────┐
      │  Router   │      │      │  IoT Devices      │
      │ Container │      │      │  (After Onboard)  │
      │           │      │      │                   │
      │ 10.0.0.1  │◄─────┴─────►│  • SmartTV        │
      │           │              │  • Bulb           │
      │ Services: │              │  • Fridge         │
      │ • NAT     │              │  • PC             │
      │ • DNS     │              │                   │
      │ • Logging │              └───────────────────┘
      └───────────┘
```

## Data Flow Example: Device Accessing Internet

```
1. Device Request
   ┌──────────┐
   │ SmartTV  │  "I want to reach google.com"
   │10.0.0.10 │
   └────┬─────┘
        │
        │ ARP: Who has 10.0.0.1?
        ▼
   ┌──────────┐
   │  Router  │  "I'm 10.0.0.1, here's my MAC"
   │10.0.0.1  │  [Logged in /var/log/onboarding.log]
   └────┬─────┘
        │
        │ DNS Query: What's google.com?
        ▼
   ┌──────────┐
   │ dnsmasq  │  Query 8.8.8.8 → Returns IP
   │on Router │  [Logged in /var/log/dnsmasq.log]
   └────┬─────┘
        │
        │ Packet: SRC=10.0.0.10, DST=142.250.X.X
        ▼
   ┌──────────┐
   │ iptables │  NAT: Change SRC to Host WAN IP
   │   NAT    │
   └────┬─────┘
        │
        │ Packet: SRC=Host_IP, DST=142.250.X.X
        ▼
   ┌──────────┐
   │ NAT      │  Forward to Host WAN
   │ Bridge   │
   └────┬─────┘
        │
        ▼
   ┌──────────┐
   │ Internet │  Reaches google.com
   └──────────┘

2. Return Path (reverse of above)
   Internet → NAT Bridge → Router iptables → SmartTV
```

## Onboarding Flow

```
Before Onboarding:
┌──────────┐         ┌──────────┐
│ SmartTV  │         │  Switch  │
│          │    X    │   (s1)   │  Not Connected
│10.0.0.10 │         │          │
└──────────┘         └──────────┘

After calling: net.onboard_device('SmartTV')

Step 1: Link Creation
┌──────────┐         ┌──────────┐
│ SmartTV  │────────►│  Switch  │
│          │  eth0   │   (s1)   │  Link Created
│10.0.0.10 │         │          │
└──────────┘         └──────────┘

Step 2: IP Configuration
┌──────────────────────┐
│ SmartTV              │
│ • ip addr add        │
│   10.0.0.10/24       │
│ • ip link set up     │
│ • Default gw: .1     │
│ • DNS: 10.0.0.1      │
└──────────────────────┘

Step 3: Network Announcement
┌──────────┐  ARP    ┌──────────┐
│ SmartTV  │────────►│  Router  │
│          │ "I'm at │          │
│10.0.0.10 │ 10.0.10"│10.0.0.1  │
└──────────┘         └──────────┘
                     [Logged with timestamp & MAC]

Step 4: Verification
┌──────────┐  PING   ┌──────────┐
│ SmartTV  │────────►│  Router  │
│          │  Reply  │          │
│10.0.0.10 │◄────────│10.0.0.1  │
└──────────┘         └──────────┘
           ✓ Connected!
```

## Router Internal Architecture

```
┌─────────────────────────────────────────────────────┐
│              Router Container (10.0.0.1)            │
│                                                     │
│  ┌────────────────────────────────────────────┐   │
│  │         Network Stack (eth0)                │   │
│  └───────────▲────────────┬───────────────────┘   │
│              │            │                        │
│         Incoming      Outgoing                     │
│              │            │                        │
│  ┌───────────▼────────────▼───────────────────┐   │
│  │        iptables (Netfilter)                 │   │
│  │  • PREROUTING                               │   │
│  │  • INPUT                                    │   │
│  │  • FORWARD                                  │   │
│  │  • OUTPUT                                   │   │
│  │  • POSTROUTING (NAT MASQUERADE)            │   │
│  └───────────▲────────────┬───────────────────┘   │
│              │            │                        │
│  ┌───────────┴────────────▼───────────────────┐   │
│  │      IP Forwarding (sysctl)                 │   │
│  │      net.ipv4.ip_forward = 1               │   │
│  └─────────────────────────────────────────────┘   │
│                                                     │
│  ┌──────────────────────────────────────────────┐  │
│  │           dnsmasq (DNS Server)               │  │
│  │  • Listen: 10.0.0.1:53                      │  │
│  │  • Upstream: 8.8.8.8, 8.8.4.4               │  │
│  │  • Log: /var/log/dnsmasq.log                │  │
│  └──────────────────────────────────────────────┘  │
│                                                     │
│  ┌──────────────────────────────────────────────┐  │
│  │      Packet Logger (Scapy/Python)            │  │
│  │  • Sniff: ARP, DHCP packets                 │  │
│  │  • Extract: MAC, IP, Hostname, Timestamp    │  │
│  │  • Write: /var/log/onboarding.log           │  │
│  └──────────────────────────────────────────────┘  │
│                                                     │
└─────────────────────────────────────────────────────┘
```

## Network Address Space

```
┌─────────────────────────────────────────────────────────┐
│                  10.0.0.0/24 Network                     │
│                                                           │
│  10.0.0.1      Router (Gateway)                          │
│  10.0.0.2-9    Reserved for future use                   │
│  10.0.0.10     SmartTV                                   │
│  10.0.0.11-19  Reserved                                  │
│  10.0.0.20     Bulb                                      │
│  10.0.0.21-29  Reserved                                  │
│  10.0.0.30     Fridge                                    │
│  10.0.0.31-39  Reserved                                  │
│  10.0.0.40     PC                                        │
│  10.0.0.41-253 Available for expansion                   │
│  10.0.0.254    NAT Bridge to Host WAN                    │
│  10.0.0.255    Broadcast address                         │
│                                                           │
└─────────────────────────────────────────────────────────┘
```

## Security and Isolation

```
┌──────────────────────────────────────────────────────────┐
│                    Host System                            │
│                                                            │
│  ┌────────────────────────────────────────────────────┐  │
│  │         Docker Network Namespace                    │  │
│  │                                                      │  │
│  │  ┌──────────────────────────────────────────────┐  │  │
│  │  │      Containernet Virtual Network             │  │  │
│  │  │      (Isolated from Host)                     │  │  │
│  │  │                                               │  │  │
│  │  │  • Containers can't access host directly     │  │  │
│  │  │  • Internet access only via NAT              │  │  │
│  │  │  • Internal network: 10.0.0.0/24             │  │  │
│  │  │  • Controlled routing through router         │  │  │
│  │  │                                               │  │  │
│  │  └──────────────────────────────────────────────┘  │  │
│  │                                                      │  │
│  └────────────────────────────────────────────────────┘  │
│                                                            │
└──────────────────────────────────────────────────────────┘
```
