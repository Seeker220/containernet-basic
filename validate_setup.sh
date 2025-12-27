#!/bin/bash
# Validation script to check if the environment is ready to run Containernet

echo "=== Containernet Environment Validation ==="
echo ""

# Check for root
if [[ $EUID -ne 0 ]]; then
   echo "❌ Not running as root. Please run with sudo"
   ROOT_OK=0
else
   echo "✅ Running as root"
   ROOT_OK=1
fi

# Check for Docker
if command -v docker &> /dev/null; then
    echo "✅ Docker is installed ($(docker --version))"
    DOCKER_OK=1
else
    echo "❌ Docker is not installed"
    DOCKER_OK=0
fi

# Check for Python3
if command -v python3 &> /dev/null; then
    echo "✅ Python3 is installed ($(python3 --version))"
    PYTHON_OK=1
else
    echo "❌ Python3 is not installed"
    PYTHON_OK=0
fi

# Check for Mininet/Containernet
if python3 -c "import mininet.net" 2>/dev/null; then
    echo "✅ Mininet/Containernet is installed"
    MININET_OK=1
else
    echo "❌ Mininet/Containernet is not installed"
    echo "   Install from: https://containernet.github.io/"
    MININET_OK=0
fi

# Check if Docker images exist
if docker images | grep -q "router.*latest"; then
    echo "✅ Router Docker image exists"
    ROUTER_IMG=1
else
    echo "⚠️  Router Docker image not found (will be built on first run)"
    ROUTER_IMG=0
fi

if docker images | grep -q "iot-device.*latest"; then
    echo "✅ IoT device Docker image exists"
    IOT_IMG=1
else
    echo "⚠️  IoT device Docker image not found (will be built on first run)"
    IOT_IMG=0
fi

# Check for required files
echo ""
echo "=== File Structure Check ==="
FILES=(
    "network_setup.py"
    "dockerfiles/Dockerfile.router"
    "dockerfiles/Dockerfile.iot"
    "router_scripts/setup_nat.sh"
    "router_scripts/packet_logger.py"
    "TESTING.md"
    "README.md"
)

ALL_FILES=1
for file in "${FILES[@]}"; do
    if [ -f "$file" ]; then
        echo "✅ $file"
    else
        echo "❌ $file missing"
        ALL_FILES=0
    fi
done

# Summary
echo ""
echo "=== Summary ==="
if [[ $ROOT_OK -eq 1 && $DOCKER_OK -eq 1 && $PYTHON_OK -eq 1 && $MININET_OK -eq 1 && $ALL_FILES -eq 1 ]]; then
    echo "✅ All requirements met! You can run the network with:"
    echo "   sudo python3 network_setup.py"
    echo "   or"
    echo "   sudo ./run_network.sh"
    exit 0
else
    echo "❌ Some requirements are not met. Please fix the issues above."
    echo ""
    if [[ $MININET_OK -eq 0 ]]; then
        echo "To install Containernet:"
        echo "  1. Follow the official guide: https://containernet.github.io/"
        echo "  2. Or use the pre-built VM/Docker image"
    fi
    exit 1
fi
