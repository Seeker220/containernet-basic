#!/usr/bin/env python3
import json
import argparse
import sys
import fcntl

BLACKLIST_FILE = "/usr/local/bin/blacklist.json"

def load_blacklist():
    try:
        with open(BLACKLIST_FILE, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError:
        print("Error: Invalid JSON in blacklist file.")
        sys.exit(1)

def save_blacklist(data):
    try:
        with open(BLACKLIST_FILE, 'w') as f:
            # Simple file locking to prevent race conditions
            fcntl.flock(f, fcntl.LOCK_EX)
            json.dump(data, f, indent=4)
            fcntl.flock(f, fcntl.LOCK_UN)
    except Exception as e:
        print(f"Error saving blacklist: {e}")
        sys.exit(1)

import subprocess

def run_cmd(cmd):
    subprocess.run(cmd, shell=True, check=False)

def apply_and_kill_state(blocked_val):
    """Force rule application and kill state for the blocked target."""
    print("  -> Applying rules immediately...")
    run_cmd("/usr/local/bin/apply_blacklist.py --once")
    
    # Check if value is IP, if so kill state
    # If domain, we rely on DNS block, no conntrack involved (UDP 53 usually prompt)
    import re
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", blocked_val):
        print(f"  -> Killing active connections to {blocked_val}...")
        run_cmd(f"conntrack -D -d {blocked_val} >/dev/null 2>&1")
        # Also kill by source just in case
        run_cmd(f"conntrack -D -s {blocked_val} >/dev/null 2>&1")

def main():
    parser = argparse.ArgumentParser(description="Manage Containernet Router Blacklist")
    subparsers = parser.add_subparsers(dest="action", required=True)

    # ADD command
    parser_add = subparsers.add_parser("add", help="Add a rule")
    parser_add.add_argument("device", help="Device name (e.g. SmartTV)")
    parser_add.add_argument("type", choices=["domain", "ip"], help="Rule type")
    parser_add.add_argument("value", help="Domain or IP to block")

    # REMOVE command
    parser_remove = subparsers.add_parser("remove", help="Remove a rule")
    parser_remove.add_argument("device", help="Device name")
    parser_remove.add_argument("type", choices=["domain", "ip"], help="Rule type")
    parser_remove.add_argument("value", help="Domain or IP to unblock")

    # SHOW command
    parser_show = subparsers.add_parser("show", help="Show current rules")

    # REGISTER command
    parser_register = subparsers.add_parser("register", help="Register a new device")
    parser_register.add_argument("device", help="Device name")
    parser_register.add_argument("mac", help="Device MAC address")

    args = parser.parse_args()
    data = load_blacklist()

    if args.action == "show":
        print(json.dumps(data, indent=4))
        return

    device = args.device

    if args.action == "register":
        mac = args.mac
        if device not in data:
            data[device] = {
                "mac": mac,
                "block_domains": [],
                "block_ips": []
            }
            save_blacklist(data)
            print(f"Registered new device: {device} ({mac})")
        else:
            # Update MAC if changed
            data[device]["mac"] = mac
            save_blacklist(data)
            print(f"Updated device: {device} ({mac})")
        return

    rule_type = args.type
    value = args.value

    if device not in data:
        print(f"Error: Device '{device}' not found in configuration.")
        print("Available devices:", list(data.keys()))
        sys.exit(1)

    key = "block_domains" if rule_type == "domain" else "block_ips"
    current_list = data[device].get(key, [])

    if args.action == "add":
        if value not in current_list:
            current_list.append(value)
            data[device][key] = current_list
            save_blacklist(data)
            print(f"Added {rule_type} block: {value} for {device}")
            apply_and_kill_state(value)
        else:
            print(f"Warning: {value} is already blocked for {device}")

    elif args.action == "remove":
        if value in current_list:
            current_list.remove(value)
            data[device][key] = current_list
            save_blacklist(data)
            print(f"Removed {rule_type} block: {value} for {device}")
            # Also apply, but no need to kill state (allowing traffic)
            run_cmd("/usr/local/bin/apply_blacklist.py --once")
        else:
            print(f"Warning: {value} was not blocked for {device}")

if __name__ == "__main__":
    main()
