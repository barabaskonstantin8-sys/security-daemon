#!/bin/bash

# Ensure the script is run with root privileges
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (use sudo ./install.sh)"
  exit 1
fi

APP_NAME="security-daemon"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/secure-startup"
LOG_DIR="/var/log/suricata"

echo "[*] Installing $APP_NAME..."

# 1. Create necessary directories
mkdir -p $CONFIG_DIR
mkdir -p $LOG_DIR

# 2. Copy the binary to the system directory
if [ ! -f "$APP_NAME" ]; then
    echo "[!] Error: Binary $APP_NAME not found. Run 'go build -o $APP_NAME main.go' first."
    exit 1
fi

cp $APP_NAME $INSTALL_DIR/$APP_NAME
chmod +x $INSTALL_DIR/$APP_NAME

# 3. Create a systemd service file
echo "[*] Setting up systemd service..."
cat <<EOF > /etc/systemd/system/$APP_NAME.service
[Unit]
Description=Security Daemon Service
After=network.target

[Service]
ExecStart=$INSTALL_DIR/$APP_NAME -config=$CONFIG_DIR/config.yaml
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF

# 4. Reload systemd, enable and restart the service
systemctl daemon-reload
systemctl enable $APP_NAME
systemctl restart $APP_NAME

echo "[+] Installation successful!"
echo "[+] Service is now active. Check status with: sudo systemctl status $APP_NAME"
