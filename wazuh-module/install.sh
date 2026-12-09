#!/usr/bin/env bash
# Production Installer for Wazuh AI Offensive Framework Detector (v0.2.0)
# Installs the zero-dependency Python engine, custom XML rules (100500-100520),
# and systemd service on a Linux Wazuh Manager host.

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo ./install.sh)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAZUH_DIR="/var/ossec"
OPT_DIR="/opt/wazuh-ai-detector"
LOG_DIR="/var/log/ai-detector"

echo "[1/4] Installing detector engine to $OPT_DIR..."
mkdir -p "$OPT_DIR" "$LOG_DIR"
cp "$SCRIPT_DIR/wodle/ai_agent_detector.py" "$OPT_DIR/ai_agent_detector.py"
chmod 755 "$OPT_DIR/ai_agent_detector.py"
touch "$LOG_DIR/alerts.jsonl"
chmod 644 "$LOG_DIR/alerts.jsonl"

echo "[2/4] Installing Wazuh XML ruleset (100500-100520)..."
if [[ -d "$WAZUH_DIR/etc/rules" ]]; then
  cp "$SCRIPT_DIR/rules/100500-ai_offensive_detector.xml" "$WAZUH_DIR/etc/rules/100500-ai_offensive_detector.xml"
  chown root:wazuh "$WAZUH_DIR/etc/rules/100500-ai_offensive_detector.xml" 2>/dev/null || true
  chmod 640 "$WAZUH_DIR/etc/rules/100500-ai_offensive_detector.xml"
else
  echo "Warning: $WAZUH_DIR/etc/rules not found. Copy rules manually." >&2
fi

echo "[3/4] Installing systemd unit..."
cp "$SCRIPT_DIR/wazuh-ai-detector.service" /etc/systemd/system/wazuh-ai-detector.service
systemctl daemon-reload

echo "[4/4] Done!"
echo "Next steps:"
echo "  1. Configure Nginx with the JSON log_format and optional honeytokens from ../nginx/."
echo "  2. Add <localfile><log_format>json</log_format><location>/var/log/ai-detector/alerts.jsonl</location></localfile> to /var/ossec/etc/ossec.conf."
echo "  3. Start services: systemctl enable --now wazuh-ai-detector && systemctl restart wazuh-manager"
