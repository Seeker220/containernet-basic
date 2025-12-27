#!/bin/bash
# Helper script to run the Containernet network

# Check if running as root
if [[ $EUID -ne 0 ]]; then
   echo "This script must be run as root (use sudo)" 
   exit 1
fi

# Check if Containernet is available
if ! python3 -c "import mininet.net" 2>/dev/null; then
    echo "Error: Containernet/Mininet not found!"
    echo "Please install Containernet first: https://containernet.github.io/"
    exit 1
fi

# Check if Docker is available
if ! command -v docker &> /dev/null; then
    echo "Error: Docker not found!"
    echo "Please install Docker first"
    exit 1
fi

echo "Starting Containernet network setup..."
echo "This will build Docker images and start the virtual network"
echo ""

# Run the network setup
python3 network_setup.py

# Cleanup after exit
echo ""
echo "Cleaning up..."
mn -c
