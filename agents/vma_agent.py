#!/usr/bin/env python3
"""
Vulnerability Management Agent (VMA)
Scans target devices for open ports, services, and known CVEs.
Calculates risk scores using NVD (National Vulnerability Database) via nvdlib.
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

# NVD API Key (get yours at https://nvd.nist.gov/developers/request-an-api-key)
NVD_API_KEY = "48c77623-0b39-45cb-9247-fb4fefa1cf5d"

# Risk score weights
CVSS_WEIGHT = 0.6
EXPOSURE_WEIGHT = 0.3
EXPLOIT_WEIGHT = 0.1

# Port risk categories
HIGH_RISK_PORTS = [21, 22, 23, 25, 53, 110, 135, 139, 143, 445, 512, 513, 514, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 27017]
MEDIUM_RISK_PORTS = [80, 443, 8080, 8443, 8000, 9000, 9090]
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
        
    def lookup_service(self, service_name: str, version: str = None, product: str = None) -> List[Dict]:
        """
        Look up CVEs for a service using NVD API.
        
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
                print(f"  [*] Searching NVD for: {keyword}")
                
                try:
                    # Search NVD - use correct parameter names for nvdlib
                    if self.api_key:
                        results = nvdlib.searchCVE(keywordSearch=keyword, key=self.api_key, limit=10)
                    else:
                        results = nvdlib.searchCVE(keywordSearch=keyword, limit=10)
                    
                    for cve in results:
                        cve_data = self._parse_cve(cve, version)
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
                    
        except Exception as e:
            print(f"[!] CVE lookup error: {e}")
        
        # Cache results
        self.cache[cache_key] = matches
        return matches
    
    def _parse_cve(self, cve, version: str = None) -> Optional[Dict]:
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
            
            return {
                "id": cve_id,
                "description": description[:200] + "..." if len(description) > 200 else description,
                "cvss": cvss_score,
                "severity": severity,
                "exploit_available": exploit_available,
                "published": str(cve.published) if hasattr(cve, 'published') else "Unknown"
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
║     VMA - Vulnerability Management Agent v2.0                ║
║     Network Security Scanner & CVE Analyzer (NVD API)        ║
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
        return
    
    for vuln in vulnerabilities:
        cve = vuln.get("cve", {})
        cvss = cve.get("cvss", 0)
        
        # Severity label
        if cvss >= 9.0:
            severity = "CRITICAL"
        elif cvss >= 7.0:
            severity = "HIGH"
        elif cvss >= 4.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"
        
        print(f"\n[{severity}] {cve.get('id', 'Unknown CVE')}")
        print(f"  Port: {vuln.get('port')} ({vuln.get('service')})")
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


def scan_target(target_ip: str, ports: str = "1-1024", aggressive: bool = False, api_key: str = None) -> Dict:
    """
    Main function to scan a target and generate vulnerability report.
    
    Args:
        target_ip: IP address to scan
        ports: Port range (default: 1-1024)
        aggressive: Enable aggressive scanning
        api_key: Optional NVD API key
        
    Returns:
        Complete scan report dictionary
    """
    print_banner()
    
    scanner = VulnerabilityScanner(target_ip, api_key=api_key)
    
    # Run port scan
    scan_results = scanner.run_port_scan(ports=ports, aggressive=aggressive)
    print_scan_results(scan_results)
    
    # Discover vulnerabilities
    vulnerabilities = scanner.discover_vulnerabilities()
    print_vulnerabilities(vulnerabilities)
    
    # Calculate risk score
    risk = scanner.calculate_risk_score(vulnerabilities)
    print_risk_assessment(risk)
    
    # Return complete report
    return {
        "target": target_ip,
        "scan_results": scan_results,
        "vulnerabilities": vulnerabilities,
        "risk_assessment": risk
    }


def main():
    """CLI entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="VMA - Vulnerability Management Agent (NVD API)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 10.0.0.10                    # Scan with default settings
  %(prog)s 10.0.0.10 -p 1-65535         # Full port scan
  %(prog)s 10.0.0.10 -A                 # Aggressive scan
  %(prog)s 10.0.0.10 -o report.json     # Save report to file
  %(prog)s 10.0.0.10 --api-key KEY      # Use NVD API key for faster lookups
        """
    )
    
    parser.add_argument("target", help="Target IP address to scan")
    parser.add_argument("-p", "--ports", default="1-1024",
                       help="Port range to scan (default: 1-1024)")
    parser.add_argument("-A", "--aggressive", action="store_true",
                       help="Enable aggressive scanning")
    parser.add_argument("-o", "--output", help="Output report to JSON file")
    parser.add_argument("--api-key", help="NVD API key for higher rate limits")
    
    args = parser.parse_args()
    
    # Run scan
    report = scan_target(args.target, ports=args.ports, aggressive=args.aggressive, api_key=args.api_key)
    
    # Save report if requested
    if args.output:
        import json
        with open(args.output, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[*] Report saved to: {args.output}")
    
    print("\n" + "=" * 60)
    print("Scan complete!")
    print("=" * 60)


if __name__ == "__main__":
    main()
