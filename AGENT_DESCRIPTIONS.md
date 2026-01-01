# Network Discovery Agent
1. Onboard device, make templist block all traffic. Tries to identify newly connected device from metadata and initial connction requests
2. Upon first Login, send user notification and predict and ask which device it is. Do not allow packet transfer before confirmation by user. Store Device Name, Sensitivity, Type, Company, Website(s) in db.
3. Initiate Blacklist/ Whitelist of Device based on Company, etc. Sensitive devices (like NAS) will use whitelist, whereas others will use blacklist.
4. After confirmation, remove templist and allow traffic.

# Auth & Creds Agent
1. Use 2FA for router admin dashboard login, check both admin portal and WiFi password in haveibeenpwned upon first login or change.

# Central Coordinator
1. Orchestrates other agents and accepts user commands from dashboard.

# Vulnerability Management Agent
1. Checks for sensitive open ports and settings on devices (upon onboarding, as well as periodically). Detect outdated firmware, weak configs, exposed services. Predict hackability of a device. 

# Traffic Monitoring and Profiling Agent
1. Profiles background network usage by a IoT Device. (Downloads pre-built profiles from our server if available. Uploads to our server after making baseline.)
2. Checks if abnormal usage by device heuristically w.r.t profile, and delegates to central coordinator. Note that this is passive, i.e. it checks captured packets in background.

# Intrusion Detection Agent
1. Detect malicious activity using signatures, anomalies, and behavioural heuristics from a device. Identifies mitm  attacks, fake certs, etc.
2. Checks IP/ domain reputation of domains not in whitelist, and delegates to central coordinator.

# Incident Response Agent
1. Edits blacklist / whitelist / templist based on decisions from central coordinator.
2. Honeypot Manager : Traps compromised devices in honeypots, generates honeytokens, and captures forensics.