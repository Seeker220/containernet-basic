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

    args = parser.parse_args()
    data = load_blacklist()

    if args.action == "show":
        print(json.dumps(data, indent=4))
        return

    device = args.device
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
        else:
            print(f"Warning: {value} is already blocked for {device}")

    elif args.action == "remove":
        if value in current_list:
            current_list.remove(value)
            data[device][key] = current_list
            save_blacklist(data)
            print(f"Removed {rule_type} block: {value} for {device}")
        else:
            print(f"Warning: {value} was not blocked for {device}")

if __name__ == "__main__":
    main()
