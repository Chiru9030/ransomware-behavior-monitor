#!/usr/bin/env bash
set -euo pipefail

# Bootstrap Ransomware Behavior Monitor v1.0.0 on Ubuntu VM with systemd
APP_DIR="/opt/ransomware-behavior-monitor"
sudo mkdir -p "$APP_DIR/data/watch_target"
sudo rsync -a --exclude='.git' ./ "$APP_DIR/"
python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --no-cache-dir -r "$APP_DIR/requirements.txt"

if [ ! -f "$APP_DIR/.env" ]; then
  cp "$APP_DIR/.env.example" "$APP_DIR/.env"
  echo "Populate EDR_API_KEY and SESSION_SECRET in $APP_DIR/.env before starting."
fi

cat <<'EOF' | sudo tee /etc/systemd/system/ransomware-monitor.service >/dev/null
[Unit]
Description=Ransomware Behavior Monitor v1.0.0 EDR Service
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/ransomware-behavior-monitor
EnvironmentFile=/opt/ransomware-behavior-monitor/.env
ExecStart=/opt/ransomware-behavior-monitor/venv/bin/python main.py serve
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now ransomware-monitor
