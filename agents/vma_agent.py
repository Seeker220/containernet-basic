#!/usr/bin/env python3
"""
Vulnerability Management Agent (VMA) v2.4
Scans target devices for open ports, services, and known CVEs.
Calculates risk scores using NVD (National Vulnerability Database) via nvdlib.
Stores results in SQLite database for persistent retrieval.
"""

import subprocess
import re
import os
import sys
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# Try to import nvdlib for CVE lookups
try:
    import nvdlib
    NVDLIB_AVAILABLE = True
except ImportError:
    NVDLIB_AVAILABLE = False
    print("[!] nvdlib not installed. Install with: pip3 install nvdlib")

# Import security database
try:
    from security_db import SecurityDB
    DB_AVAILABLE = True
except ImportError:
    DB_AVAILABLE = False

# NVD API Key (get yours at https://nvd.nist.gov/developers/request-an-api-key)
NVD_API_KEY = "48c77623-0b39-45cb-9247-fb4fefa1cf5d"

# Risk score weights
CVSS_WEIGHT = 0.6
EXPOSURE_WEIGHT = 0.3
EXPLOIT_WEIGHT = 0.1

# Port risk categories
HIGH_RISK_PORTS = [21, 22, 23, 25, 53, 110, 135, 139, 143, 445, 512, 513, 514, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 27017]
MEDIUM_RISK_PORTS = [80, 443, 8080, 8443, 8000, 9000, 9090, 2121]
LOW_RISK_PORTS = [123, 161, 162, 389, 636, 993, 995]

# Service to keyword mapping for CVE searches
SERVICE_KEYWORDS = {
    "ssh": ["openssh", "ssh"],
    "http": ["apache", "nginx", "httpd", "http server"],
    "https": ["apache", "nginx", "httpd", "http server"],
    "mysql": ["mysql", "mariadb"],
    "postgresql": ["postgresql", "postgres"],
    "ftp": ["vsftpd", "proftpd", "pure-ftpd", "ftp"],
    "telnet": ["telnetd", "telnet"],
    "smtp": ["postfix", "sendmail", "exim", "smtp"],
    "dns": ["bind", "dnsmasq", "dns"],
    "smb": ["samba", "smb", "cifs"],
    "microsoft-ds": ["samba", "smb", "windows"],
    "netbios-ssn": ["samba", "netbios", "smb"],
    "rdp": ["remote desktop", "rdp", "ms-wbt-server"],
    "vnc": ["vnc", "realvnc", "tightvnc"],
    "redis": ["redis"],
    "mongodb": ["mongodb", "mongo"],
    "docker": ["docker"],
    "mqtt": ["mosquitto", "mqtt"],
    "snmp": ["snmp", "net-snmp"],
    "ldap": ["openldap", "ldap"],
    "ntp": ["ntp", "ntpd"]
}


class CVEDatabase:
    """CVE Database handler using NVD API via nvdlib."""
    
    def __init__(self, api_key: str = NVD_API_KEY):
        """
        Initialize CVE Database.
        
        Args:
            api_key: Optional NVD API key for higher rate limits
        """
        self.api_key = api_key
        self.cache = {}  # Simple in-memory cache
    
    def _parse_version(self, version_str: str) -> Tuple[List[int], str]:
        """
        Parse version string into comparable components.
        
        Args:
            version_str: Version string like "3.0.5", "8.2p1", "2.4.41"
            
        Returns:
            Tuple of (version_numbers_list, full_version_str)
        """
        if not version_str:
            return ([], "")
        
        # Clean up version string - extract numeric parts
        # Handle formats like: "3.0.5", "8.2p1", "2.4.41", "4ubuntu0.13"
        version_str = version_str.strip().lower()
        
        # Extract leading version numbers (e.g., "8.2p1" -> [8, 2])
        version_parts = []
        current_num = ""
        for char in version_str:
            if char.isdigit():
                current_num += char
            elif char == '.' and current_num:
                version_parts.append(int(current_num))
                current_num = ""
            elif current_num:
                # Hit a non-digit, non-dot - save current number and stop
                version_parts.append(int(current_num))
                break
        
        # Don't forget the last number
        if current_num:
            version_parts.append(int(current_num))
        
        return (version_parts, version_str)
    
    def _version_in_range(self, target_version: str, start_version: str, end_version: str, 
                          start_inclusive: bool = True, end_inclusive: bool = True) -> bool:
        """
        Check if target version falls within a version range.
        
        Args:
            target_version: Version to check (e.g., "3.0.5")
            start_version: Start of range (e.g., "3.0.0")
            end_version: End of range (e.g., "3.0.10")
            start_inclusive: Include start version in range
            end_inclusive: Include end version in range
            
        Returns:
            True if target is in range
        """
        target_parts, _ = self._parse_version(target_version)
        start_parts, _ = self._parse_version(start_version) if start_version else ([], "")
        end_parts, _ = self._parse_version(end_version) if end_version else ([], "")
        
        if not target_parts:
            return False  # Can't compare without version
        
        # Pad lists to same length for comparison
        max_len = max(len(target_parts), len(start_parts) if start_parts else 0, len(end_parts) if end_parts else 0)
        target_parts.extend([0] * (max_len - len(target_parts)))
        if start_parts:
            start_parts.extend([0] * (max_len - len(start_parts)))
        if end_parts:
            end_parts.extend([0] * (max_len - len(end_parts)))
        
        # Check against start
        if start_parts:
            if start_inclusive:
                if target_parts < start_parts:
                    return False
            else:
                if target_parts <= start_parts:
                    return False
        
        # Check against end
        if end_parts:
            if end_inclusive:
                if target_parts > end_parts:
                    return False
            else:
                if target_parts >= end_parts:
                    return False
        
        return True
    
    def _check_cpe_match(self, cve, product: str, version: str) -> Tuple[bool, str]:
        """
        Check if a CVE's CPE configurations match the product/version.
        Uses STRICT matching - only returns True if we can confirm the version is affected.
        
        Args:
            cve: CVE object from nvdlib
            product: Product name (e.g., "vsftpd", "OpenSSH")
            version: Version string (e.g., "3.0.5", "8.2p1")
            
        Returns:
            Tuple of (is_match, match_reason)
        """
        if not version:
            return (False, "No version provided - cannot verify")
        
        product_lower = product.lower() if product else ""
        target_version_parts, _ = self._parse_version(version)
        
        if not target_version_parts:
            return (False, "Could not parse version")
        
        # Map common product names to their CPE identifiers
        product_cpe_map = {
            'vsftpd': ['vsftpd'],
            'proftpd': ['proftpd'],
            'openssh': ['openssh', 'ssh'],
            'apache': ['apache', 'http_server', 'httpd'],
            'samba': ['samba'],
            'nginx': ['nginx'],
            'mysql': ['mysql', 'mariadb'],
            'mariadb': ['mariadb', 'mysql'],
            'postgresql': ['postgresql'],
            'redis': ['redis'],
            'telnetd': ['telnetd', 'telnet', 'inetutils'],
        }
        
        # Get CPE product names to look for
        cpe_products = product_cpe_map.get(product_lower, [product_lower])
        
        # Try to get CPE configurations from CVE
        try:
            cpe_matches = []
            
            # Try configurations (newer nvdlib)
            if hasattr(cve, 'configurations'):
                for config in cve.configurations:
                    if hasattr(config, 'nodes'):
                        for node in config.nodes:
                            if hasattr(node, 'cpeMatch'):
                                cpe_matches.extend(node.cpeMatch)
            
            # Try direct cpe attribute
            if hasattr(cve, 'cpe'):
                cpe_list = cve.cpe if isinstance(cve.cpe, list) else [cve.cpe]
                cpe_matches.extend(cpe_list)
            
            if not cpe_matches:
                # No CPE data - be conservative and exclude
                return (False, "No CPE data - cannot verify")
            
            # Track if we found our product in any CPE
            found_product = False
            version_matched = False
            
            for match in cpe_matches:
                cpe_uri = ""
                if hasattr(match, 'criteria'):
                    cpe_uri = match.criteria.lower()
                elif hasattr(match, 'cpe23Uri'):
                    cpe_uri = match.cpe23Uri.lower()
                elif isinstance(match, str):
                    cpe_uri = match.lower()
                
                if not cpe_uri:
                    continue
                
                # Check if this CPE is for our product
                cpe_parts = cpe_uri.split(':')
                if len(cpe_parts) < 5:
                    continue
                
                cpe_product = cpe_parts[4] if len(cpe_parts) > 4 else ""
                
                # Check if CPE product matches our product
                product_match = any(p in cpe_product or cpe_product in p for p in cpe_products)
                if not product_match:
                    continue
                
                found_product = True
                
                # Check if this CPE entry is marked as vulnerable
                vulnerable = getattr(match, 'vulnerable', True)
                if not vulnerable:
                    continue
                
                # Get version constraints
                ver_start_inc = getattr(match, 'versionStartIncluding', None)
                ver_start_exc = getattr(match, 'versionStartExcluding', None)
                ver_end_inc = getattr(match, 'versionEndIncluding', None)
                ver_end_exc = getattr(match, 'versionEndExcluding', None)
                
                version_start = ver_start_inc or ver_start_exc
                version_end = ver_end_inc or ver_end_exc
                start_inclusive = ver_start_inc is not None
                end_inclusive = ver_end_inc is not None
                
                # If there are version constraints, check them
                if version_start or version_end:
                    if self._version_in_range(version, version_start, version_end, start_inclusive, end_inclusive):
                        return (True, f"Version {version} in range [{version_start or '*'} - {version_end or '*'}]")
                    continue  # Our version is outside this range
                
                # Check exact version in CPE URI
                if len(cpe_parts) >= 6:
                    cpe_version = cpe_parts[5]
                    
                    # Skip if CPE version is wildcard
                    if cpe_version in ['*', '-', '']:
                        # Wildcard means all versions - but be careful
                        # Check if the CVE is actually about this specific product
                        # by looking at the description
                        if hasattr(cve, 'descriptions') and cve.descriptions:
                            for desc in cve.descriptions:
                                if desc.lang == 'en':
                                    desc_lower = desc.value.lower()
                                    # Check if description mentions specific versions
                                    if any(p in desc_lower for p in cpe_products):
                                        # Product mentioned - likely applicable
                                        version_matched = True
                                        break
                        continue
                    
                    # Parse CPE version and compare
                    cpe_ver_parts, _ = self._parse_version(cpe_version)
                    
                    if cpe_ver_parts:
                        # Check if our version matches or is close
                        # Match if major.minor match (e.g., 3.0.5 matches 3.0.x)
                        min_len = min(len(target_version_parts), len(cpe_ver_parts), 2)
                        if target_version_parts[:min_len] == cpe_ver_parts[:min_len]:
                            return (True, f"Version match: {cpe_version}")
            
            # If we found product but no version matched
            if found_product:
                if version_matched:
                    return (True, "Product match with wildcard version")
                return (False, f"Product found but version {version} not in affected versions")
            
            # Product not found in CPEs - this CVE is not about our product
            return (False, "Product not found in CVE's CPE list")
            
        except Exception as e:
            # On error, be conservative and EXCLUDE the CVE
            return (False, f"CPE check error: {e}")
    
    def _check_description_relevance(self, cve, product: str, service_name: str) -> Tuple[bool, str]:
        """
        Check if CVE description is actually relevant to the product/service.
        Used when no version info is available to filter false positives.
        
        Args:
            cve: CVE object from nvdlib
            product: Product name (e.g., "Linux telnetd")
            service_name: Service name (e.g., "telnet")
            
        Returns:
            Tuple of (is_relevant, reason)
        """
        # Keywords that indicate the CVE is about a specific device/vendor, not generic software
        device_indicators = [
            'router', 'firmware', 'device', 'iot', 'camera', 'dvr', 'nvr',
            'modem', 'gateway', 'access point', 'switch', 'fiberhome',
            'juplink', 'dlink', 'd-link', 'tp-link', 'tplink', 'netgear',
            'linksys', 'asus', 'zyxel', 'huawei', 'cisco', 'mikrotik',
            'ubiquiti', 'hikvision', 'dahua', 'tenda', 'xiaomi'
        ]
        
        # Get product name parts for matching
        product_lower = product.lower() if product else ""
        service_lower = service_name.lower()
        
        # Extract meaningful product keywords
        product_keywords = []
        if product_lower:
            # Split product name and filter short words
            parts = product_lower.replace('-', ' ').replace('_', ' ').split()
            product_keywords = [p for p in parts if len(p) > 2 and p not in ['the', 'and', 'for']]
        
        try:
            description = ""
            if hasattr(cve, 'descriptions') and cve.descriptions:
                for desc in cve.descriptions:
                    if desc.lang == 'en':
                        description = desc.value.lower()
                        break
            
            if not description:
                return (True, "No description to check")
            
            # Check if description mentions specific devices/vendors
            for indicator in device_indicators:
                if indicator in description:
                    # Check if our product is actually mentioned
                    if product_keywords:
                        if not any(kw in description for kw in product_keywords):
                            return (False, f"CVE is about specific device ({indicator}), not {product}")
                    else:
                        return (False, f"CVE is about specific device ({indicator})")
            
            # For telnet specifically, filter out device-specific CVEs
            if service_lower == 'telnet':
                # Check if it's about a generic telnet daemon
                generic_telnet = ['telnetd', 'telnet daemon', 'inetutils', 'netkit', 'gnu inetutils']
                if any(gt in description for gt in generic_telnet):
                    return (True, "Generic telnet daemon CVE")
                
                # If CVE mentions telnet but in context of a specific device
                if 'telnet' in description:
                    # Look for device model numbers or specific vendor names
                    import re
                    model_pattern = r'\b[a-z]{2,}-?\d{2,}[a-z]*\b'  # e.g., HG6245D, RX4-1500
                    if re.search(model_pattern, description):
                        return (False, "CVE mentions specific device model")
            
            return (True, "Description appears relevant")
            
        except Exception as e:
            return (True, f"Description check error: {e}")
        
    def lookup_service(self, service_name: str, version: str = None, product: str = None) -> List[Dict]:
        """
        Look up CVEs for a service using NVD API with version filtering.
        
        Args:
            service_name: Name of the service (e.g., 'ssh', 'http', 'mysql')
            version: Optional version string
            product: Optional product name (e.g., 'OpenSSH', 'Apache')
            
        Returns:
            List of matching CVE entries
        """
        if not NVDLIB_AVAILABLE:
            print("[!] nvdlib not available, skipping CVE lookup")
            return []
        
        matches = []
        checked_count = 0
        filtered_count = 0
        desc_filtered = 0
        
        # Build search keyword
        search_term = product.lower() if product else service_name.lower()
        
        # Get keywords for this service
        keywords = SERVICE_KEYWORDS.get(service_name.lower(), [service_name.lower()])
        if product:
            keywords = [product.lower()] + keywords
        
        # Check cache first
        cache_key = f"{search_term}:{version or 'all'}"
        if cache_key in self.cache:
            return self.cache[cache_key]
        
        try:
            for keyword in keywords[:2]:  # Limit to 2 keywords to avoid too many API calls
                print(f"  [*] Searching NVD for: {keyword}" + (f" (version {version})" if version else " (no version)"))
                
                try:
                    # Search NVD - use correct parameter names for nvdlib
                    if self.api_key:
                        results = nvdlib.searchCVE(keywordSearch=keyword, key=self.api_key, limit=20)
                    else:
                        results = nvdlib.searchCVE(keywordSearch=keyword, limit=20)
                    
                    for cve in results:
                        checked_count += 1
                        
                        # Check if version matches CVE's affected versions
                        if version and product:
                            is_match, reason = self._check_cpe_match(cve, product, version)
                            if not is_match:
                                filtered_count += 1
                                continue  # Skip this CVE - version not affected
                        else:
                            # No version provided - use description relevance check
                            is_relevant, reason = self._check_description_relevance(cve, product, service_name)
                            if not is_relevant:
                                desc_filtered += 1
                                continue  # Skip this CVE - not relevant to our product
                        
                        cve_data = self._parse_cve(cve, version, product)
                        if cve_data and cve_data["id"] not in [m["id"] for m in matches]:
                            matches.append(cve_data)
                            
                        # Limit to 5 CVEs per service
                        if len(matches) >= 5:
                            break
                            
                except Exception as e:
                    print(f"  [!] NVD API error: {e}")
                    continue
                
                if matches:
                    break  # Found some results, stop searching
            
            if checked_count > 0:
                filter_msg = f"  [*] Checked {checked_count} CVEs"
                if filtered_count > 0:
                    filter_msg += f", filtered {filtered_count} by version"
                if desc_filtered > 0:
                    filter_msg += f", filtered {desc_filtered} by relevance"
                print(filter_msg)
                    
        except Exception as e:
            print(f"[!] CVE lookup error: {e}")
        
        # Cache results
        self.cache[cache_key] = matches
        return matches
    
    def _parse_cve(self, cve, version: str = None, product: str = None) -> Optional[Dict]:
        """Parse CVE object from nvdlib into our format."""
        try:
            cve_id = cve.id
            
            # Get CVSS score (try v3.1, v3.0, then v2)
            cvss_score = 0.0
            severity = "UNKNOWN"
            
            if hasattr(cve, 'v31score') and cve.v31score:
                cvss_score = float(cve.v31score)
                severity = cve.v31severity if hasattr(cve, 'v31severity') else self._cvss_to_severity(cvss_score)
            elif hasattr(cve, 'v30score') and cve.v30score:
                cvss_score = float(cve.v30score)
                severity = cve.v30severity if hasattr(cve, 'v30severity') else self._cvss_to_severity(cvss_score)
            elif hasattr(cve, 'v2score') and cve.v2score:
                cvss_score = float(cve.v2score)
                severity = self._cvss_to_severity(cvss_score)
            
            # Get description
            description = "No description available"
            if hasattr(cve, 'descriptions') and cve.descriptions:
                for desc in cve.descriptions:
                    if desc.lang == 'en':
                        description = desc.value
                        break
            
            # Check for known exploits (simplified check based on references)
            exploit_available = False
            if hasattr(cve, 'references') and cve.references:
                for ref in cve.references:
                    if hasattr(ref, 'tags') and ref.tags:
                        if 'Exploit' in ref.tags:
                            exploit_available = True
                            break
            
            # Determine version match status
            version_match = "unknown"
            if version and product:
                is_match, reason = self._check_cpe_match(cve, product, version)
                version_match = "confirmed" if is_match else "not_affected"
            
            return {
                "id": cve_id,
                "description": description[:200] + "..." if len(description) > 200 else description,
                "cvss": cvss_score,
                "severity": severity,
                "exploit_available": exploit_available,
                "published": str(cve.published) if hasattr(cve, 'published') else "Unknown",
                "version_match": version_match
            }
            
        except Exception as e:
            print(f"  [!] Error parsing CVE: {e}")
            return None
    
    def _cvss_to_severity(self, score: float) -> str:
        """Convert CVSS score to severity rating."""
        if score >= 9.0:
            return "CRITICAL"
        elif score >= 7.0:
            return "HIGH"
        elif score >= 4.0:
            return "MEDIUM"
        elif score > 0:
            return "LOW"
        return "NONE"
    
    def get_cve_details(self, cve_id: str) -> Optional[Dict]:
        """Get details for a specific CVE."""
        if not NVDLIB_AVAILABLE:
            return None
            
        try:
            if self.api_key:
                results = nvdlib.searchCVE(cveId=cve_id, key=self.api_key)
            else:
                results = nvdlib.searchCVE(cveId=cve_id)
            if results:
                return self._parse_cve(results[0])
        except Exception as e:
            print(f"[!] Error fetching CVE {cve_id}: {e}")
        return None


class VulnerabilityScanner:
    """Nmap-based vulnerability scanner."""
    
    def __init__(self, target: str, api_key: str = None):
        self.target = target
        self.scan_results = {}
        self.cve_db = CVEDatabase(api_key=api_key)
        
    def run_port_scan(self, ports: str = "1-1024", aggressive: bool = False) -> Dict:
        """
        Run nmap port scan on target.
        
        Args:
            ports: Port range to scan (default: 1-1024)
            aggressive: Enable aggressive scanning with version detection
            
        Returns:
            Dictionary with scan results
        """
        print(f"\n[*] Starting port scan on {self.target}")
        print(f"[*] Port range: {ports}")
        print(f"[*] Scan type: {'Aggressive' if aggressive else 'Standard'}")
        print("-" * 60)
        
        # Build nmap command
        cmd = ["nmap", "-Pn", "-v"]  # Skip host discovery, verbose
        
        if aggressive:
            cmd.extend(["-sV", "-sC", "-A"])  # Version detection, scripts, aggressive
        else:
            cmd.extend(["-sV"])  # Just version detection
            
        cmd.extend(["-p", ports, self.target])
        cmd.append("-oX")  # Output as XML for parsing
        cmd.append("-")  # Output to stdout
        
        print(f"[*] Running: {' '.join(cmd)}")
        print("[*] Please wait, scanning in progress...")
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if result.returncode != 0 and result.stderr:
                print(f"[!] Nmap stderr: {result.stderr[:500]}")
            self.scan_results = self._parse_nmap_output(result.stdout)
            print(f"[*] Scan complete. Found {len(self.scan_results.get('ports', []))} open ports.")
            return self.scan_results
        except subprocess.TimeoutExpired:
            print("[!] Scan timed out after 300 seconds")
            return {}
        except FileNotFoundError:
            print("[!] nmap not found. Please install nmap.")
            return {}
        except Exception as e:
            print(f"[!] Scan error: {e}")
            import traceback
            traceback.print_exc()
            return {}
    
    def _parse_nmap_output(self, xml_output: str) -> Dict:
        """Parse nmap XML output into structured data."""
        results = {
            "target": self.target,
            "scan_time": datetime.now().isoformat(),
            "ports": [],
            "os_info": None
        }
        
        # Simple regex parsing for port info
        port_pattern = r'<port protocol="(\w+)" portid="(\d+)">'
        state_pattern = r'<state state="(\w+)"'
        service_pattern = r'<service name="([^"]*)"(?:[^>]*product="([^"]*)")?(?:[^>]*version="([^"]*)")?'
        
        # Find all ports
        port_blocks = re.split(r'</port>', xml_output)
        
        for block in port_blocks:
            port_match = re.search(port_pattern, block)
            if not port_match:
                continue
                
            protocol = port_match.group(1)
            port_num = int(port_match.group(2))
            
            state_match = re.search(state_pattern, block)
            state = state_match.group(1) if state_match else "unknown"
            
            service_match = re.search(service_pattern, block)
            service_name = service_match.group(1) if service_match else "unknown"
            product = service_match.group(2) if service_match and service_match.group(2) else ""
            version = service_match.group(3) if service_match and service_match.group(3) else ""
            
            if state == "open":
                results["ports"].append({
                    "port": port_num,
                    "protocol": protocol,
                    "state": state,
                    "service": service_name,
                    "product": product,
                    "version": version
                })
        
        return results
    
    def discover_vulnerabilities(self) -> List[Dict]:
        """
        Discover vulnerabilities based on scan results.
        
        Returns:
            List of discovered vulnerabilities
        """
        vulnerabilities = []
        
        open_ports = self.scan_results.get("ports", [])
        print(f"\n[*] Looking up CVEs in NVD database for {len(open_ports)} services...")
        print("-" * 60)
        
        if not open_ports:
            print("[!] No open ports found to analyze.")
            return vulnerabilities
        
        for i, port_info in enumerate(open_ports, 1):
            service = port_info.get("service", "unknown")
            version = port_info.get("version", "")
            product = port_info.get("product", "")
            port = port_info.get("port")
            
            print(f"\n[{i}/{len(open_ports)}] Analyzing port {port}/{service}")
            if product:
                print(f"         Product: {product} {version}")
            
            if service == "unknown":
                print(f"         Skipping unknown service")
                continue
            
            # Look up CVEs for this service
            print(f"         Querying NVD API...")
            cves = self.cve_db.lookup_service(service, version, product)
            
            if cves:
                print(f"         Found {len(cves)} potential CVEs")
                for cve in cves:
                    vulnerabilities.append({
                        "port": port,
                        "service": service,
                        "product": product,
                        "version": version,
                        "cve": cve
                    })
            else:
                print(f"         No CVEs found")
        
        print(f"\n[*] CVE lookup complete. Total: {len(vulnerabilities)} vulnerabilities found.")
        return vulnerabilities
    
    def calculate_risk_score(self, vulnerabilities: List[Dict]) -> Dict:
        """
        Calculate overall risk score for the target.
        
        Args:
            vulnerabilities: List of discovered vulnerabilities
            
        Returns:
            Risk assessment dictionary
        """
        if not vulnerabilities and not self.scan_results.get("ports"):
            return {
                "score": 0,
                "rating": "UNKNOWN",
                "details": "No scan data available"
            }
        
        # Base score from open ports
        port_score = 0
        open_ports = self.scan_results.get("ports", [])
        
        for port_info in open_ports:
            port = port_info.get("port")
            if port in HIGH_RISK_PORTS:
                port_score += 15
            elif port in MEDIUM_RISK_PORTS:
                port_score += 8
            elif port in LOW_RISK_PORTS:
                port_score += 3
            else:
                port_score += 5
        
        # Cap port score at 40
        port_score = min(port_score, 40)
        
        # CVE-based score
        cve_score = 0
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0
        
        for vuln in vulnerabilities:
            cve = vuln.get("cve", {})
            cvss = cve.get("cvss", 5.0)
            
            if cvss >= 9.0:
                cve_score += 25
                critical_count += 1
            elif cvss >= 7.0:
                cve_score += 15
                high_count += 1
            elif cvss >= 4.0:
                cve_score += 8
                medium_count += 1
            else:
                cve_score += 3
                low_count += 1
        
        # Cap CVE score at 60
        cve_score = min(cve_score, 60)
        
        # Total score (0-100)
        total_score = port_score + cve_score
        
        # Determine rating
        if total_score >= 80:
            rating = "CRITICAL"
        elif total_score >= 60:
            rating = "HIGH"
        elif total_score >= 40:
            rating = "MEDIUM"
        elif total_score >= 20:
            rating = "LOW"
        else:
            rating = "MINIMAL"
        
        return {
            "score": total_score,
            "rating": rating,
            "port_score": port_score,
            "cve_score": cve_score,
            "open_ports": len(open_ports),
            "vulnerabilities": {
                "critical": critical_count,
                "high": high_count,
                "medium": medium_count,
                "low": low_count,
                "total": len(vulnerabilities)
            }
        }


def print_banner():
    """Print VMA banner."""
    banner = """
╔══════════════════════════════════════════════════════════════╗
║     VMA - Vulnerability Management Agent v2.3                ║
║     Network Security Scanner & CVE Analyzer (NVD API)        ║
║     STRICT Version + Description Relevance Filtering         ║
╚══════════════════════════════════════════════════════════════╝
"""
    print(banner)
    if not NVDLIB_AVAILABLE:
        print("⚠️  WARNING: nvdlib not installed. CVE lookup disabled.")
        print("   Install with: pip3 install nvdlib\n")


def print_scan_results(results: Dict):
    """Pretty print scan results."""
    print("\n" + "=" * 60)
    print("                    SCAN RESULTS")
    print("=" * 60)
    print(f"Target: {results.get('target', 'Unknown')}")
    print(f"Scan Time: {results.get('scan_time', 'Unknown')}")
    print("-" * 60)
    
    ports = results.get("ports", [])
    if not ports:
        print("No open ports discovered")
        return
        
    print(f"\nOpen Ports: {len(ports)}")
    print("-" * 60)
    print(f"{'PORT':<8} {'STATE':<8} {'SERVICE':<12} {'PRODUCT':<20} {'VERSION'}")
    print("-" * 60)
    
    for port in ports:
        print(f"{port['port']:<8} {port['state']:<8} {port['service']:<12} {port.get('product', ''):<20} {port.get('version', '')}")


def print_vulnerabilities(vulnerabilities: List[Dict]):
    """Pretty print discovered vulnerabilities."""
    print("\n" + "=" * 60)
    print("               DISCOVERED VULNERABILITIES")
    print("=" * 60)
    
    if not vulnerabilities:
        print("No known vulnerabilities found for detected services")
        print("(Version-aware filtering applied)")
        return
    
    for vuln in vulnerabilities:
        cve = vuln.get("cve", {})
        cvss = cve.get("cvss", 0)
        version_match = cve.get("version_match", "unknown")
        
        # Severity label
        if cvss >= 9.0:
            severity = "CRITICAL"
        elif cvss >= 7.0:
            severity = "HIGH"
        elif cvss >= 4.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"
        
        # Version match indicator
        if version_match == "confirmed":
            match_indicator = "✓ CONFIRMED"
        elif version_match == "not_affected":
            match_indicator = "? POTENTIAL"
        else:
            match_indicator = ""
        
        print(f"\n[{severity}] {cve.get('id', 'Unknown CVE')} {match_indicator}")
        print(f"  Port: {vuln.get('port')} ({vuln.get('service')})")
        if vuln.get('version'):
            print(f"  Version: {vuln.get('version')}")
        print(f"  CVSS Score: {cvss}")
        print(f"  Published: {cve.get('published', 'Unknown')}")
        print(f"  Description: {cve.get('description', 'No description')[:80]}...")
        if cve.get("exploit_available"):
            print("  ⚠️  PUBLIC EXPLOIT AVAILABLE")


def print_risk_assessment(risk: Dict):
    """Pretty print risk assessment."""
    print("\n" + "=" * 60)
    print("                 RISK ASSESSMENT")
    print("=" * 60)
    
    score = risk.get("score", 0)
    rating = risk.get("rating", "UNKNOWN")
    
    # Score bar visualization
    bar_length = 40
    filled = int(score / 100 * bar_length)
    bar = "█" * filled + "░" * (bar_length - filled)
    
    print(f"\nOverall Risk Score: {score}/100")
    print(f"[{bar}]")
    print(f"\nRisk Rating: {rating}")
    
    print(f"\nBreakdown:")
    print(f"  • Port Exposure Score: {risk.get('port_score', 0)}/40")
    print(f"  • CVE Vulnerability Score: {risk.get('cve_score', 0)}/60")
    print(f"  • Open Ports: {risk.get('open_ports', 0)}")
    
    vulns = risk.get("vulnerabilities", {})
    print(f"\nVulnerability Summary:")
    print(f"  • Critical: {vulns.get('critical', 0)}")
    print(f"  • High: {vulns.get('high', 0)}")
    print(f"  • Medium: {vulns.get('medium', 0)}")
    print(f"  • Low: {vulns.get('low', 0)}")
    print(f"  • Total: {vulns.get('total', 0)}")
    
    # Recommendations
    print("\n" + "-" * 60)
    print("RECOMMENDATIONS:")
    if rating == "CRITICAL":
        print("  ⚠️  IMMEDIATE ACTION REQUIRED")
        print("  • Isolate this device from the network")
        print("  • Apply security patches urgently")
        print("  • Review and close unnecessary ports")
    elif rating == "HIGH":
        print("  • Schedule immediate security review")
        print("  • Update vulnerable services")
        print("  • Implement firewall rules")
    elif rating == "MEDIUM":
        print("  • Plan security updates")
        print("  • Monitor for suspicious activity")
        print("  • Review service configurations")
    else:
        print("  • Continue regular security monitoring")
        print("  • Keep services updated")


def scan_target(target_ip: str, ports: str = "1-1024", aggressive: bool = False, 
                api_key: str = None, device_id: str = None, device_name: str = None) -> Dict:
    """
    Main function to scan a target and generate vulnerability report.
    Results are automatically saved to SQLite database.
    
    Args:
        target_ip: IP address to scan
        ports: Port range (default: 1-1024)
        aggressive: Enable aggressive scanning
        api_key: Optional NVD API key
        device_id: Device ID for database storage
        device_name: Device name for database storage
        
    Returns:
        Complete scan report dictionary
    """
    print_banner()
    
    # Initialize database
    db = None
    scan_id = None
    if DB_AVAILABLE:
        try:
            db = SecurityDB()
            
            # Generate device_id if not provided
            if not device_id:
                device_id = target_ip.replace('.', '_')
            if not device_name:
                device_name = f"Device_{target_ip}"
            
            # Register device
            db.register_device(device_id, device_name, target_ip)
            
            # Start scan record
            scan_id = db.start_scan(device_id, "vuln_scan", ports)
            print(f"[*] Database: Scan #{scan_id} started for {device_id}")
        except Exception as e:
            print(f"[!] Database error: {e}")
            db = None
    
    scanner = VulnerabilityScanner(target_ip, api_key=api_key)
    
    # Run port scan
    scan_results = scanner.run_port_scan(ports=ports, aggressive=aggressive)
    print_scan_results(scan_results)
    
    # Save ports to database
    if db and scan_results.get("services"):
        try:
            port_list = []
            for svc in scan_results["services"]:
                port_list.append({
                    "port": svc.get("port"),
                    "protocol": svc.get("protocol", "tcp"),
                    "state": svc.get("state", "open"),
                    "service": svc.get("name"),
                    "product": svc.get("product"),
                    "version": svc.get("version"),
                    "extra_info": svc.get("extrainfo"),
                })
            db.store_open_ports(device_id, port_list, scan_id)
            print(f"[*] Database: Stored {len(port_list)} open ports")
        except Exception as e:
            print(f"[!] Error saving ports: {e}")
    
    # Discover vulnerabilities
    vulnerabilities = scanner.discover_vulnerabilities()
    print_vulnerabilities(vulnerabilities)
    
    # Save CVEs to database
    if db and vulnerabilities:
        try:
            cve_list = []
            for vuln in vulnerabilities:
                cve_list.append({
                    "port": vuln.get("port"),
                    "cve_id": vuln.get("cve", {}).get("id"),
                    "cvss": vuln.get("cve", {}).get("cvss"),
                    "description": vuln.get("cve", {}).get("description"),
                    "service": vuln.get("service"),
                    "product": vuln.get("product"),
                    "version": vuln.get("version"),
                })
            db.store_cves(device_id, cve_list, scan_id)
            print(f"[*] Database: Stored {len(cve_list)} CVEs")
        except Exception as e:
            print(f"[!] Error saving CVEs: {e}")
    
    # Calculate risk score
    risk = scanner.calculate_risk_score(vulnerabilities)
    print_risk_assessment(risk)
    
    # Update device risk in database
    if db:
        try:
            db.update_device_risk(device_id, risk.get("total_score", 0), risk.get("rating", "UNKNOWN"))
            
            # Complete scan record
            scan_summary = {
                "ports_found": len(scan_results.get("services", [])),
                "cves_found": len(vulnerabilities),
                "risk_score": risk.get("total_score"),
                "risk_rating": risk.get("rating"),
            }
            db.complete_scan(scan_id, scan_summary, "completed")
            print(f"[*] Database: Scan #{scan_id} completed")
        except Exception as e:
            print(f"[!] Error finalizing scan: {e}")
    
    # Return complete report
    return {
        "target": target_ip,
        "device_id": device_id,
        "scan_id": scan_id,
        "scan_results": scan_results,
        "vulnerabilities": vulnerabilities,
        "risk_assessment": risk
    }


def main():
    """CLI entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="VMA - Vulnerability Management Agent v2.4 (NVD API + SQLite)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 10.0.0.10                    # Scan with default settings
  %(prog)s 10.0.0.10 -p 1-65535         # Full port scan
  %(prog)s 10.0.0.10 -A                 # Aggressive scan
  %(prog)s 10.0.0.10 -o report.json     # Save report to file
  %(prog)s 10.0.0.10 --device laptop    # Associate with device ID
  %(prog)s 10.0.0.10 --api-key KEY      # Use NVD API key for faster lookups
  
Database Commands:
  %(prog)s --db-stats                   # Show database statistics
  %(prog)s --db-devices                 # List all scanned devices
  %(prog)s --db-cves --device laptop    # Show CVEs for a device
  %(prog)s --db-ports --device laptop   # Show open ports for a device
        """
    )
    
    parser.add_argument("target", nargs="?", help="Target IP address to scan")
    parser.add_argument("-p", "--ports", default="1-1024",
                       help="Port range to scan (default: 1-1024)")
    parser.add_argument("-A", "--aggressive", action="store_true",
                       help="Enable aggressive scanning")
    parser.add_argument("-o", "--output", help="Output report to JSON file")
    parser.add_argument("--api-key", help="NVD API key for higher rate limits")
    parser.add_argument("--device", help="Device ID for database storage")
    parser.add_argument("--name", help="Device name for database storage")
    
    # Database query options
    parser.add_argument("--db-stats", action="store_true", help="Show database statistics")
    parser.add_argument("--db-devices", action="store_true", help="List all devices")
    parser.add_argument("--db-cves", action="store_true", help="Show CVEs (use --device for specific device)")
    parser.add_argument("--db-ports", action="store_true", help="Show ports (use --device for specific device)")
    parser.add_argument("--db-scans", action="store_true", help="Show scan history")
    
    args = parser.parse_args()
    
    # Handle database query commands
    if args.db_stats or args.db_devices or args.db_cves or args.db_ports or args.db_scans:
        if not DB_AVAILABLE:
            print("[!] Database not available")
            return
        
        db = SecurityDB()
        
        if args.db_stats:
            stats = db.get_global_stats()
            print("\n" + "=" * 50)
            print("VMA Database Statistics")
            print("=" * 50)
            print(f"Total Devices Scanned: {stats['total_devices']}")
            print(f"Total CVEs Found: {stats['total_cves']}")
            print(f"  - CRITICAL: {stats['cve_by_severity']['CRITICAL']}")
            print(f"  - HIGH: {stats['cve_by_severity']['HIGH']}")
            print(f"  - MEDIUM: {stats['cve_by_severity']['MEDIUM']}")
            print(f"  - LOW: {stats['cve_by_severity']['LOW']}")
            print(f"Scans in last 24h: {stats['scans_last_24h']}")
            return
        
        if args.db_devices:
            devices = db.get_all_devices()
            if not devices:
                print("No devices in database")
                return
            print("\n" + "=" * 80)
            print(f"{'Device ID':<20} {'Name':<15} {'IP':<15} {'Risk':<10} {'Last Scan':<20}")
            print("=" * 80)
            for d in devices:
                print(f"{d['device_id']:<20} {d['name']:<15} {d['ip'] or 'N/A':<15} "
                      f"{d['risk_rating']:<10} {str(d['last_seen'])[:19]:<20}")
            return
        
        if args.db_cves:
            if args.device:
                cves = db.get_device_cves(args.device)
                title = f"CVEs for {args.device}"
            else:
                cves = db.get_all_cves()
                title = "All CVEs"
            
            if not cves:
                print("No CVEs found")
                return
            print("\n" + "=" * 100)
            print(title)
            print("=" * 100)
            print(f"{'CVE ID':<20} {'CVSS':<6} {'Severity':<10} {'Port':<6} {'Service':<15} {'Product':<20}")
            print("-" * 100)
            for c in cves[:30]:
                print(f"{c['cve_id'] or 'N/A':<20} {c['cvss_score'] or 0:<6.1f} {c['severity']:<10} "
                      f"{c['port'] or 'N/A':<6} {(c['service_name'] or 'N/A')[:15]:<15} {(c['product'] or 'N/A')[:20]:<20}")
            return
        
        if args.db_ports:
            if not args.device:
                print("Error: --device required for --db-ports")
                return
            ports = db.get_open_ports(args.device)
            if not ports:
                print(f"No ports found for {args.device}")
                return
            print("\n" + "=" * 80)
            print(f"Open Ports for {args.device}")
            print("=" * 80)
            print(f"{'Port':<8} {'Proto':<6} {'Service':<15} {'Product':<20} {'Version':<15}")
            print("-" * 80)
            for p in ports:
                print(f"{p['port']:<8} {p['protocol']:<6} {(p['service_name'] or 'N/A')[:15]:<15} "
                      f"{(p['product'] or 'N/A')[:20]:<20} {(p['version'] or 'N/A')[:15]:<15}")
            return
        
        if args.db_scans:
            device_id = args.device
            if device_id:
                scans = db.get_device_scans(device_id)
            else:
                # Get recent scans for all devices
                with db.get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute('''
                        SELECT s.*, d.name as device_name FROM scans s
                        JOIN devices d ON s.device_id = d.device_id
                        ORDER BY s.started_at DESC LIMIT 20
                    ''')
                    scans = [dict(row) for row in cursor.fetchall()]
            
            if not scans:
                print("No scans found")
                return
            print("\n" + "=" * 90)
            print("Scan History")
            print("=" * 90)
            print(f"{'ID':<5} {'Device':<15} {'Type':<12} {'Status':<10} {'Ports':<10} {'CVEs':<6} {'Started':<20}")
            print("-" * 90)
            for s in scans:
                summary = s.get('summary', {}) or {}
                if isinstance(summary, str):
                    import json
                    summary = json.loads(summary)
                print(f"{s['id']:<5} {s['device_id'][:15]:<15} {s['scan_type']:<12} {s['status']:<10} "
                      f"{summary.get('ports_found', 'N/A'):<10} {summary.get('cves_found', 'N/A'):<6} "
                      f"{str(s['started_at'])[:19]:<20}")
            return
    
    # Regular scan mode
    if not args.target:
        parser.print_help()
        return
    
    # Run scan
    report = scan_target(
        args.target, 
        ports=args.ports, 
        aggressive=args.aggressive, 
        api_key=args.api_key,
        device_id=args.device,
        device_name=args.name
    )
    
    # Save report if requested
    if args.output:
        import json
        with open(args.output, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[*] Report saved to: {args.output}")
    
    print("\n" + "=" * 60)
    print("Scan complete! Results saved to database.")
    print("Use --db-cves --device <id> to retrieve CVEs later.")
    print("=" * 60)


if __name__ == "__main__":
    main()
