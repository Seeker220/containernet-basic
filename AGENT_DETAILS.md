# Agent Details

Detailed specifications for each agent in the IoT Security Gateway.

> **Architecture:** All agents communicate **only through the Central Coordinator (CC)**. No direct agent-to-agent invocation.

---

## 1. Network Discovery Agent (NDA)

**Purpose:** Discovers and onboards new devices with user confirmation.

### Invoked By
- Central Coordinator (on new MAC detection from Proxy)
- Central Coordinator (manual re-scan request)

### Can Invoke
- **Central Coordinator only**

### Tools & Fingerprinting Methods

| # | Method | Data Source | What It Reveals |
|---|--------|-------------|-----------------|
| 1 | OUI Lookup | MAC prefix | Manufacturer (Apple, Samsung, Espressif) |
| 2 | DHCP Fingerprint | Options 55, 60 | OS type, device class |
| 3 | mDNS/Bonjour | Service announcements | Device name, services offered |
| 4 | SSDP/UPnP | Discovery broadcasts | Device model, manufacturer |
| 5 | DNS Pattern | First domains queried | ntp.apple.com → Apple device |
| 6 | HTTP User-Agent | Initial HTTP requests | Browser, OS, device model |
| 7 | TCP/IP Stack | TTL, window size | OS fingerprint (p0f-style) |
| 8 | JA3 Hash | TLS ClientHello | Application/browser identity |
| 9 | ML Classifier | All above combined | High-confidence device prediction |

### What It Does
1. **Detection:** Monitors ARP traffic and DHCP leases for new MACs
2. **Fingerprinting:** Collects all available signals (see table above)
3. **Prediction:** ML model combines fingerprints for device classification
4. **Report to CC:** Sends device info + prediction for user confirmation
5. **Storage:** Saves to Security Database after CC confirms

---

## 2. Auth & Creds Agent (ACA)

**Purpose:** Manages authentication security for the router itself.

### Invoked By
- Central Coordinator (on login attempt)
- Central Coordinator (password change event)
- Central Coordinator (periodic audit)

### Can Invoke
- **Central Coordinator only**

### Tools
| Tool | Purpose |
|------|---------|
| TOTP Generator | 2FA code generation |
| HaveIBeenPwned API | Check password breaches |
| Password Strength Checker | Evaluate password quality |
| Session Manager | Handle login sessions |

### What It Does
1. **2FA Enforcement:** Requires TOTP for admin dashboard login
2. **Password Audit:** Checks admin + WiFi passwords against HaveIBeenPwned
3. **Report to CC:** Notifies CC of breach findings or weak passwords
4. **Session Security:** Manages secure sessions, auto-logout

---

## 3. Vulnerability Management Agent (VMA)

**Purpose:** Scans devices for vulnerabilities and assesses risk.

### Invoked By
- Central Coordinator (on device onboard)
- Central Coordinator (manual scan request)
- Central Coordinator (periodic scheduled scan)

### Can Invoke
- **Central Coordinator only**

### Tools
| Tool | Purpose |
|------|---------|
| Nmap | Port scanning, service detection |
| NVD API (nvdlib) | CVE lookup |
| Banner Grabber | Identify service versions |
| Firmware Checker | Detect outdated firmware |
| Risk Calculator | Compute hackability score |

### What It Does
1. **Port Scan:** Discovers open ports on each device
2. **Service Detection:** Identifies running services + versions
3. **CVE Lookup:** Queries NVD for known vulnerabilities
4. **Firmware Check:** Compares against known vulnerable versions
5. **Risk Scoring:** Computes hackability score (0-100)
6. **Report to CC:** Sends findings for alerting/action

### Risk Score Calculation
```
Risk Score = Σ(CVE_CVSS × Weight) + Port_Penalty + Firmware_Penalty
```

---

## 4. Traffic Monitoring and Profiling Agent (TMA)

**Purpose:** Profiles normal device behavior and detects anomalies.

### Invoked By
- Central Coordinator (start profiling)
- Central Coordinator (check for anomalies)
- Receives packet feed from Packet Capturer (passive)

### Can Invoke
- **Central Coordinator only**

### Tools
| Tool | Purpose |
|------|---------|
| Flow Extractor | Extract per-flow features |
| Profile Manager | Store/compare baselines |
| Autoencoder (PyTorch) | Learn normal patterns (ML-based) |
| **Heuristic Comparator** | Rule-based anomaly detection (see below) |
| Cloud Sync | Download/upload profiles |

### Heuristic Comparison Rules
| Rule | Baseline | Alert Threshold |
|------|----------|-----------------|
| Daily data usage | avg_daily_bytes | >200% of baseline |
| New domains contacted | known_domains | Any unknown domain |
| New ports used | typical_ports | Connection to unusual port |
| Peak hour deviation | peak_hours | Activity outside expected hours |
| Packet size anomaly | avg_packet_size | >3σ deviation |

### What It Does

**Network Usage Profiler:**
1. Capture traffic for N hours, build baseline profile
2. Extract 35+ features per flow
3. Save baseline to database
4. Cloud sync: download pre-built profiles if available

**Traffic Inspector:**
1. Process packet stream passively (background)
2. Compare against baseline using Autoencoder MSE
3. Report significant deviations to CC

---

## 5. Intrusion Detection Agent (IDA)

**Purpose:** Detects active attacks and malicious activity.

### Invoked By
- Receives packet feed from Packet Capturer (passive)
- Central Coordinator (check domain reputation)

### Can Invoke
- **Central Coordinator only**

### Tools
| Tool | Purpose |
|------|---------|
| Signature Matcher | Known attack patterns |
| Anomaly Detector | Behavioral analysis |
| Certificate Validator | Detect fake certs |
| Reputation API | Check IP/domain reputation |

### What It Does
1. **Signature Detection:** SQL injection, XSS, known malware
2. **Anomaly Detection:** Brute force, port scan, DDoS patterns
3. **MITM Detection:** Certificate fingerprint validation
4. **Reputation Check:** Query threat intelligence for domains
5. **Report to CC:** Send attack details with severity

### Detection Rules
```
BRUTE_FORCE: >10 connections to same port in 5s
PORT_SCAN: >15 different ports probed in 10s
SYN_FLOOD: >100 half-open connections in 10s
FAKE_CERT: Certificate issuer changed for known domain
```

---

## 6. Incident Response Agent (IRA)

**Purpose:** Executes blocking actions and manages containment.

### Invoked By
- **Central Coordinator only** (all blocking decisions go through CC)

### Can Invoke
- **Central Coordinator only** (reports action completion)
- Directly controls: Transparent Proxy, OVS Switch, Honeypot

### Tools
| Tool | Purpose |
|------|---------|
| Blacklist Manager | Block IP/domain permanently |
| Whitelist Manager | Allow-only mode for sensitive devices |
| Templist Manager | Temporary block until user confirms |
| OVS Controller | Modify switch flow rules |
| Honeypot Controller | Redirect to honeypot |
| Forensics Capturer | Capture packets for analysis |

### What It Does

**List Management:**
- **Templist:** Temporary block for new/suspicious devices
- **Blacklist:** Permanent block for bad actors
- **Whitelist:** Allow-only for sensitive devices

**Honeypot Manager:**
- Redirect compromised device to honeypot VLAN
- Generate honeytokens (fake credentials/files)
- Full packet capture for forensics

---

## 7. Central Coordinator (CC)

**Purpose:** Orchestrates all agents and handles user interactions. **Single hub for all agent communication.**

### Invoked By
- All agents (report events, request decisions)
- User Dashboard (manual commands)
- Heartbeat Monitor (router compromise)

### Can Invoke
- **All agents** (NDA, VMA, TMA, IDA, IRA, ACA)
- Security Database (read/write)
- User Notifier (push notifications)

### Tools
| Tool | Purpose |
|------|---------|
| Message Queue | Inter-agent communication |
| Dashboard API | User command interface |
| Decision Engine | Automated policy decisions |
| User Notifier | Push/email alerts |

### What It Does
1. **Orchestration:** Routes messages between agents
2. **User Commands:** Accepts manual actions from dashboard
3. **Decision Making:** Auto-resolves low-severity events
4. **Escalation:** Prompts user for high-severity decisions
5. **Logging:** Central audit log of all actions

### Message Flow
```
┌─────────────────────────────────────────────────────┐
│                  CENTRAL COORDINATOR                 │
│                                                      │
│  [Inbox] ← NDA: "New device detected"               │
│         ← VMA: "Critical CVE found"                 │
│         ← IDA: "Attack detected"                    │
│         ← TMA: "Anomalous traffic"                  │
│         ← User: "Block device X"                    │
│                                                      │
│  [Decision Engine]                                   │
│         ├── Low → Log only                          │
│         ├── Medium → Block + Notify                 │
│         └── High → User prompt                      │
│                                                      │
│  [Outbox] → IRA: "Block IP X"                       │
│           → VMA: "Scan device Z"                    │
│           → User: "Approve this device?"            │
└─────────────────────────────────────────────────────┘
```

---

## Agent Communication Map

```
                         ┌─────────────────────┐
                         │   User Dashboard    │
                         └──────────┬──────────┘
                                    │
                                    ▼
┌──────────────────────────────────────────────────────────────┐
│                                                              │
│   NDA ────┐                                      ┌──── IRA   │
│           │                                      │           │
│   ACA ────┼──────→ CENTRAL COORDINATOR ←─────────┼──── IDA   │
│           │              │    │                  │           │
│   VMA ────┘              │    │                  └──── TMA   │
│                          ▼    ▼                              │
│                    ┌─────────────────┐                       │
│                    │ Security DB     │                       │
│                    │ User Notifier   │                       │
│                    └─────────────────┘                       │
└──────────────────────────────────────────────────────────────┘
```

---

## Shared Resources

| Resource | Accessed By | Purpose |
|----------|-------------|---------|
| Security Database | All agents | Persistent storage |
| Packet Capturer | TMA, IDA | Traffic capture |
| Transparent Proxy | IRA only | Traffic interception |
| OVS Switch | IRA only | Flow rules |
| User Notifier | CC only | Push alerts |
