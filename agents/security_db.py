#!/usr/bin/env python3
"""
Security Database - SQLite storage for VMA and DRSPA agents.
Stores: Devices, Open Ports, CVEs, Scans, Traffic Events, Exploits.
"""

import sqlite3
import json
import os
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from contextlib import contextmanager

# Database location
DB_PATH = "/var/lib/security_agents/security.db"

class SecurityDB:
    """
    SQLite database for security agents.
    Stores scan results, CVEs, traffic events persistently.
    """
    
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._ensure_db_dir()
        self._init_db()
    
    def _ensure_db_dir(self):
        """Ensure database directory exists."""
        db_dir = os.path.dirname(self.db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)
    
    @contextmanager
    def get_connection(self):
        """Get database connection with context manager."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row  # Return rows as dicts
        try:
            yield conn
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            conn.close()
    
    def _init_db(self):
        """Initialize database schema."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # ==================== DEVICES TABLE ====================
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT UNIQUE NOT NULL,
                    name TEXT NOT NULL,
                    ip TEXT,
                    mac TEXT,
                    device_type TEXT DEFAULT 'unknown',
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    risk_score REAL DEFAULT 0,
                    risk_rating TEXT DEFAULT 'UNKNOWN'
                )
            ''')
            
            # ==================== SCANS TABLE ====================
            # Track when scans were run
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    scan_type TEXT NOT NULL,  -- 'port_scan', 'vuln_scan', 'full_scan'
                    port_range TEXT,
                    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    completed_at TIMESTAMP,
                    status TEXT DEFAULT 'running',  -- 'running', 'completed', 'failed'
                    summary TEXT,  -- JSON summary
                    FOREIGN KEY (device_id) REFERENCES devices(device_id)
                )
            ''')
            
            # ==================== OPEN PORTS TABLE ====================
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS open_ports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    scan_id INTEGER,
                    port INTEGER NOT NULL,
                    protocol TEXT DEFAULT 'tcp',
                    state TEXT DEFAULT 'open',
                    service_name TEXT,
                    product TEXT,
                    version TEXT,
                    extra_info TEXT,
                    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id),
                    FOREIGN KEY (scan_id) REFERENCES scans(id),
                    UNIQUE(device_id, port, protocol)
                )
            ''')
            
            # ==================== CVEs TABLE ====================
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS cves (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    scan_id INTEGER,
                    port INTEGER,
                    cve_id TEXT NOT NULL,
                    cvss_score REAL,
                    severity TEXT,  -- 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
                    description TEXT,
                    service_name TEXT,
                    product TEXT,
                    version TEXT,
                    cpe TEXT,
                    published_date TEXT,
                    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id),
                    FOREIGN KEY (scan_id) REFERENCES scans(id),
                    UNIQUE(device_id, cve_id, port)
                )
            ''')
            
            # ==================== TRAFFIC EVENTS TABLE ====================
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS traffic_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,  -- 'suspicious', 'normal', 'blocked'
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT,
                    description TEXT,
                    details TEXT,  -- JSON
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id)
                )
            ''')
            
            # ==================== EXPLOIT ATTEMPTS TABLE ====================
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS exploit_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    attack_type TEXT NOT NULL,  -- 'brute_force', 'port_scan', 'ddos', 'payload_exploit'
                    severity TEXT,  -- 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
                    src_ip TEXT,
                    dst_ip TEXT,
                    dst_port INTEGER,
                    service TEXT,
                    description TEXT,
                    details TEXT,  -- JSON with full alert data
                    related_cves TEXT,  -- JSON array of CVE IDs
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id)
                )
            ''')
            
            # ==================== INDEXES ====================
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_device_id ON devices(device_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_cve_device ON cves(device_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_cve_severity ON cves(severity)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_ports_device ON open_ports(device_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_exploits_device ON exploit_attempts(device_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_exploits_time ON exploit_attempts(timestamp)')
            
            print(f"[*] Database initialized: {self.db_path}")
    
    # ==================== DEVICE OPERATIONS ====================
    
    def register_device(self, device_id: str, name: str, ip: str = None, 
                       mac: str = None, device_type: str = "unknown") -> bool:
        """Register or update a device."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO devices (device_id, name, ip, mac, device_type)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    name = excluded.name,
                    ip = excluded.ip,
                    mac = COALESCE(excluded.mac, devices.mac),
                    device_type = excluded.device_type,
                    last_seen = CURRENT_TIMESTAMP
            ''', (device_id, name, ip, mac, device_type))
            return True
    
    def get_device(self, device_id: str) -> Optional[Dict]:
        """Get device by ID."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM devices WHERE device_id = ?', (device_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    def get_all_devices(self) -> List[Dict]:
        """Get all registered devices."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM devices ORDER BY last_seen DESC')
            return [dict(row) for row in cursor.fetchall()]
    
    def update_device_risk(self, device_id: str, risk_score: float, risk_rating: str):
        """Update device risk score."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE devices SET risk_score = ?, risk_rating = ?, last_seen = CURRENT_TIMESTAMP
                WHERE device_id = ?
            ''', (risk_score, risk_rating, device_id))
    
    # ==================== SCAN OPERATIONS ====================
    
    def start_scan(self, device_id: str, scan_type: str, port_range: str = None) -> int:
        """Start a new scan and return scan ID."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO scans (device_id, scan_type, port_range, status)
                VALUES (?, ?, ?, 'running')
            ''', (device_id, scan_type, port_range))
            return cursor.lastrowid
    
    def complete_scan(self, scan_id: int, summary: Dict, status: str = "completed"):
        """Mark scan as completed."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE scans SET completed_at = CURRENT_TIMESTAMP, status = ?, summary = ?
                WHERE id = ?
            ''', (status, json.dumps(summary), scan_id))
    
    def get_scan(self, scan_id: int) -> Optional[Dict]:
        """Get scan by ID."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM scans WHERE id = ?', (scan_id,))
            row = cursor.fetchone()
            if row:
                result = dict(row)
                if result.get('summary'):
                    result['summary'] = json.loads(result['summary'])
                return result
            return None
    
    def get_device_scans(self, device_id: str, limit: int = 10) -> List[Dict]:
        """Get recent scans for a device."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM scans WHERE device_id = ?
                ORDER BY started_at DESC LIMIT ?
            ''', (device_id, limit))
            results = []
            for row in cursor.fetchall():
                r = dict(row)
                if r.get('summary'):
                    r['summary'] = json.loads(r['summary'])
                results.append(r)
            return results
    
    def get_latest_scan(self, device_id: str, scan_type: str = None) -> Optional[Dict]:
        """Get the most recent scan for a device."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if scan_type:
                cursor.execute('''
                    SELECT * FROM scans WHERE device_id = ? AND scan_type = ?
                    ORDER BY started_at DESC LIMIT 1
                ''', (device_id, scan_type))
            else:
                cursor.execute('''
                    SELECT * FROM scans WHERE device_id = ?
                    ORDER BY started_at DESC LIMIT 1
                ''', (device_id,))
            row = cursor.fetchone()
            if row:
                result = dict(row)
                if result.get('summary'):
                    result['summary'] = json.loads(result['summary'])
                return result
            return None
    
    # ==================== PORT OPERATIONS ====================
    
    def store_open_ports(self, device_id: str, ports: List[Dict], scan_id: int = None):
        """Store discovered open ports."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            for port_info in ports:
                cursor.execute('''
                    INSERT INTO open_ports (device_id, scan_id, port, protocol, state, 
                                           service_name, product, version, extra_info)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(device_id, port, protocol) DO UPDATE SET
                        scan_id = excluded.scan_id,
                        state = excluded.state,
                        service_name = excluded.service_name,
                        product = excluded.product,
                        version = excluded.version,
                        extra_info = excluded.extra_info,
                        discovered_at = CURRENT_TIMESTAMP
                ''', (
                    device_id,
                    scan_id,
                    port_info.get('port'),
                    port_info.get('protocol', 'tcp'),
                    port_info.get('state', 'open'),
                    port_info.get('service') or port_info.get('name'),
                    port_info.get('product'),
                    port_info.get('version'),
                    port_info.get('extra_info')
                ))
    
    def get_open_ports(self, device_id: str) -> List[Dict]:
        """Get all open ports for a device."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM open_ports WHERE device_id = ? AND state = 'open'
                ORDER BY port
            ''', (device_id,))
            return [dict(row) for row in cursor.fetchall()]
    
    def get_port_list(self, device_id: str) -> List[int]:
        """Get just port numbers for a device."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT port FROM open_ports WHERE device_id = ? AND state = 'open'
                ORDER BY port
            ''', (device_id,))
            return [row['port'] for row in cursor.fetchall()]
    
    # ==================== CVE OPERATIONS ====================
    
    def store_cves(self, device_id: str, cves: List[Dict], scan_id: int = None):
        """Store discovered CVEs."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            for cve_info in cves:
                # Extract CVE data - handle different formats
                cve_id = cve_info.get('cve_id') or cve_info.get('id')
                cvss = cve_info.get('cvss') or cve_info.get('cvss_score') or 0
                
                # Determine severity from CVSS
                if cvss >= 9.0:
                    severity = 'CRITICAL'
                elif cvss >= 7.0:
                    severity = 'HIGH'
                elif cvss >= 4.0:
                    severity = 'MEDIUM'
                else:
                    severity = 'LOW'
                
                cursor.execute('''
                    INSERT INTO cves (device_id, scan_id, port, cve_id, cvss_score, severity,
                                     description, service_name, product, version, cpe, published_date)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(device_id, cve_id, port) DO UPDATE SET
                        scan_id = excluded.scan_id,
                        cvss_score = excluded.cvss_score,
                        severity = excluded.severity,
                        description = excluded.description,
                        discovered_at = CURRENT_TIMESTAMP
                ''', (
                    device_id,
                    scan_id,
                    cve_info.get('port'),
                    cve_id,
                    cvss,
                    severity,
                    cve_info.get('description', '')[:1000],  # Limit description
                    cve_info.get('service') or cve_info.get('service_name'),
                    cve_info.get('product'),
                    cve_info.get('version'),
                    cve_info.get('cpe'),
                    cve_info.get('published_date')
                ))
    
    def get_device_cves(self, device_id: str) -> List[Dict]:
        """Get all CVEs for a device."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM cves WHERE device_id = ?
                ORDER BY cvss_score DESC
            ''', (device_id,))
            return [dict(row) for row in cursor.fetchall()]
    
    def get_cve_summary(self, device_id: str) -> Dict:
        """Get CVE summary counts by severity."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT severity, COUNT(*) as count FROM cves
                WHERE device_id = ? GROUP BY severity
            ''', (device_id,))
            result = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'total': 0}
            for row in cursor.fetchall():
                result[row['severity']] = row['count']
                result['total'] += row['count']
            return result
    
    def get_all_cves(self) -> List[Dict]:
        """Get all CVEs across all devices."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT c.*, d.name as device_name, d.ip as device_ip
                FROM cves c
                JOIN devices d ON c.device_id = d.device_id
                ORDER BY c.cvss_score DESC
            ''')
            return [dict(row) for row in cursor.fetchall()]
    
    # ==================== TRAFFIC & EXPLOIT OPERATIONS ====================
    
    def log_traffic_event(self, device_id: str, event_type: str, src_ip: str, 
                         dst_ip: str, dst_port: int, protocol: str,
                         description: str, details: Dict = None):
        """Log a traffic event."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO traffic_events (device_id, event_type, src_ip, dst_ip, 
                                           src_port, dst_port, protocol, description, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (device_id, event_type, src_ip, dst_ip, None, dst_port, protocol,
                  description, json.dumps(details) if details else None))
    
    def log_exploit_attempt(self, device_id: str, attack_type: str, severity: str,
                           src_ip: str, dst_ip: str, dst_port: int, service: str,
                           description: str, details: Dict = None, related_cves: List[str] = None):
        """Log an exploit attempt."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO exploit_attempts (device_id, attack_type, severity, src_ip, dst_ip,
                                             dst_port, service, description, details, related_cves)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (device_id, attack_type, severity, src_ip, dst_ip, dst_port, service,
                  description, json.dumps(details) if details else None,
                  json.dumps(related_cves) if related_cves else None))
    
    def get_exploit_attempts(self, device_id: str = None, limit: int = 100) -> List[Dict]:
        """Get exploit attempts, optionally filtered by device."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if device_id:
                cursor.execute('''
                    SELECT * FROM exploit_attempts WHERE device_id = ?
                    ORDER BY timestamp DESC LIMIT ?
                ''', (device_id, limit))
            else:
                cursor.execute('''
                    SELECT ea.*, d.name as device_name
                    FROM exploit_attempts ea
                    JOIN devices d ON ea.device_id = d.device_id
                    ORDER BY ea.timestamp DESC LIMIT ?
                ''', (limit,))
            
            results = []
            for row in cursor.fetchall():
                r = dict(row)
                if r.get('details'):
                    r['details'] = json.loads(r['details'])
                if r.get('related_cves'):
                    r['related_cves'] = json.loads(r['related_cves'])
                results.append(r)
            return results
    
    def get_exploit_count(self, device_id: str) -> int:
        """Get count of exploit attempts for a device."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT COUNT(*) as count FROM exploit_attempts WHERE device_id = ?
            ''', (device_id,))
            return cursor.fetchone()['count']
    
    # ==================== STATISTICS ====================
    
    def get_global_stats(self) -> Dict:
        """Get global statistics."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Device count
            cursor.execute('SELECT COUNT(*) as count FROM devices')
            device_count = cursor.fetchone()['count']
            
            # CVE counts
            cursor.execute('''
                SELECT severity, COUNT(*) as count FROM cves GROUP BY severity
            ''')
            cve_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
            total_cves = 0
            for row in cursor.fetchall():
                cve_counts[row['severity']] = row['count']
                total_cves += row['count']
            
            # Exploit count
            cursor.execute('SELECT COUNT(*) as count FROM exploit_attempts')
            exploit_count = cursor.fetchone()['count']
            
            # Risk distribution
            cursor.execute('''
                SELECT risk_rating, COUNT(*) as count FROM devices GROUP BY risk_rating
            ''')
            risk_dist = {}
            for row in cursor.fetchall():
                risk_dist[row['risk_rating']] = row['count']
            
            # Recent scan count
            cursor.execute('''
                SELECT COUNT(*) as count FROM scans 
                WHERE started_at > datetime('now', '-24 hours')
            ''')
            recent_scans = cursor.fetchone()['count']
            
            return {
                "total_devices": device_count,
                "total_cves": total_cves,
                "cve_by_severity": cve_counts,
                "total_exploit_attempts": exploit_count,
                "risk_distribution": risk_dist,
                "scans_last_24h": recent_scans,
            }
    
    def get_device_summary(self, device_id: str) -> Dict:
        """Get complete summary for a device."""
        device = self.get_device(device_id)
        if not device:
            return {"error": "Device not found"}
        
        ports = self.get_open_ports(device_id)
        cves = self.get_device_cves(device_id)
        cve_summary = self.get_cve_summary(device_id)
        exploits = self.get_exploit_attempts(device_id, limit=10)
        latest_scan = self.get_latest_scan(device_id)
        
        return {
            "device": device,
            "open_ports": ports,
            "port_count": len(ports),
            "cves": cves,
            "cve_summary": cve_summary,
            "recent_exploits": exploits,
            "exploit_count": self.get_exploit_count(device_id),
            "latest_scan": latest_scan,
        }


# ==================== CLI Interface ====================

def print_table(headers: List[str], rows: List[List], title: str = None):
    """Print a formatted table."""
    if title:
        print(f"\n{title}")
        print("=" * len(title))
    
    # Calculate column widths
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    
    # Print header
    header_line = " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(header_line)
    print("-" * len(header_line))
    
    # Print rows
    for row in rows:
        print(" | ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))


def main():
    """CLI interface for database operations."""
    import argparse
    
    parser = argparse.ArgumentParser(description="Security Database CLI")
    parser.add_argument("command", choices=[
        "init", "devices", "ports", "cves", "exploits", "stats", "device-summary"
    ])
    parser.add_argument("--device", "-d", help="Device ID")
    parser.add_argument("--db", default=DB_PATH, help="Database path")
    
    args = parser.parse_args()
    db = SecurityDB(args.db)
    
    if args.command == "init":
        print("[+] Database initialized successfully")
    
    elif args.command == "devices":
        devices = db.get_all_devices()
        if devices:
            headers = ["ID", "Name", "IP", "Risk Score", "Risk Rating", "Last Seen"]
            rows = [[d['device_id'], d['name'], d['ip'], d['risk_score'], 
                    d['risk_rating'], d['last_seen']] for d in devices]
            print_table(headers, rows, "Registered Devices")
        else:
            print("No devices registered")
    
    elif args.command == "ports":
        if not args.device:
            print("Error: --device required")
            return
        ports = db.get_open_ports(args.device)
        if ports:
            headers = ["Port", "Protocol", "Service", "Product", "Version"]
            rows = [[p['port'], p['protocol'], p['service_name'], 
                    p['product'], p['version']] for p in ports]
            print_table(headers, rows, f"Open Ports: {args.device}")
        else:
            print(f"No open ports for {args.device}")
    
    elif args.command == "cves":
        if args.device:
            cves = db.get_device_cves(args.device)
            title = f"CVEs for {args.device}"
        else:
            cves = db.get_all_cves()
            title = "All CVEs"
        
        if cves:
            headers = ["CVE ID", "CVSS", "Severity", "Service", "Port"]
            rows = [[c['cve_id'], c['cvss_score'], c['severity'], 
                    c['service_name'], c['port']] for c in cves[:20]]
            print_table(headers, rows, title)
        else:
            print("No CVEs found")
    
    elif args.command == "exploits":
        exploits = db.get_exploit_attempts(args.device)
        if exploits:
            headers = ["Time", "Type", "Severity", "Source", "Port", "Description"]
            rows = [[e['timestamp'][:19], e['attack_type'], e['severity'],
                    e['src_ip'], e['dst_port'], e['description'][:40]] for e in exploits[:20]]
            print_table(headers, rows, "Exploit Attempts")
        else:
            print("No exploit attempts recorded")
    
    elif args.command == "stats":
        stats = db.get_global_stats()
        print("\n=== Global Statistics ===")
        print(f"Total Devices: {stats['total_devices']}")
        print(f"Total CVEs: {stats['total_cves']}")
        print(f"  - Critical: {stats['cve_by_severity']['CRITICAL']}")
        print(f"  - High: {stats['cve_by_severity']['HIGH']}")
        print(f"  - Medium: {stats['cve_by_severity']['MEDIUM']}")
        print(f"  - Low: {stats['cve_by_severity']['LOW']}")
        print(f"Total Exploit Attempts: {stats['total_exploit_attempts']}")
        print(f"Scans (24h): {stats['scans_last_24h']}")
    
    elif args.command == "device-summary":
        if not args.device:
            print("Error: --device required")
            return
        summary = db.get_device_summary(args.device)
        if "error" in summary:
            print(f"Error: {summary['error']}")
            return
        
        d = summary['device']
        print(f"\n=== Device Summary: {d['name']} ===")
        print(f"ID: {d['device_id']}")
        print(f"IP: {d['ip']}")
        print(f"MAC: {d['mac']}")
        print(f"Risk Score: {d['risk_score']} ({d['risk_rating']})")
        print(f"\nOpen Ports: {summary['port_count']}")
        for p in summary['open_ports'][:10]:
            print(f"  - {p['port']}/{p['protocol']} ({p['service_name']})")
        print(f"\nCVEs: {summary['cve_summary']['total']}")
        print(f"  Critical: {summary['cve_summary']['CRITICAL']}")
        print(f"  High: {summary['cve_summary']['HIGH']}")
        print(f"  Medium: {summary['cve_summary']['MEDIUM']}")
        print(f"  Low: {summary['cve_summary']['LOW']}")
        print(f"\nExploit Attempts: {summary['exploit_count']}")


if __name__ == "__main__":
    main()
