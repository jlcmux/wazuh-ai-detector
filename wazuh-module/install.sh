#!/usr/bin/env bash
# Production Installer for Wazuh AI Offensive Framework Detector (v1.0.0)
# Installs:
#   1. Scale-invariant behavioral engine (`ai_agent_detector.py` v1.0)
#   2. Cognitive Defense Gateway (`cognitive_gateway.py` v1.0: JA4H + Polymorphic + Tarpit)
#   3. Wazuh XML ruleset (`100500-ai_offensive_detector.xml`, rules 100500-100535)
#   4. Wazuh v4 Stateful Active Response (`ai-cognitive-tarpit.py`)
#   5. systemd service units (`wazuh-ai-detector.service`, `wazuh-ai-gateway.service`)

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo ./install.sh)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAZUH_DIR="/var/ossec"
OPT_DIR="/opt/wazuh-ai-detector"
LOG_DIR="/var/log/ai-detector"
NGINX_LOG_DIR="/var/log/nginx"

echo "[1/5] Installing detector engine & cognitive gateway to $OPT_DIR..."
mkdir -p "$OPT_DIR" "$LOG_DIR" "$NGINX_LOG_DIR"
cp "$SCRIPT_DIR/wodle/ai_agent_detector.py" "$OPT_DIR/ai_agent_detector.py"
cp "$SCRIPT_DIR/proxy/cognitive_gateway.py" "$OPT_DIR/cognitive_gateway.py"
chmod 755 "$OPT_DIR/ai_agent_detector.py" "$OPT_DIR/cognitive_gateway.py"
touch "$LOG_DIR/alerts.jsonl" "$LOG_DIR/containment_state.json"
chmod 664 "$LOG_DIR/alerts.jsonl" "$LOG_DIR/containment_state.json"
chown root:wazuh "$LOG_DIR" "$LOG_DIR/alerts.jsonl" "$LOG_DIR/containment_state.json" 2>/dev/null || true

echo "[2/5] Installing Wazuh XML ruleset (100500-100535)..."
if [[ -d "$WAZUH_DIR/etc/rules" ]]; then
  cp "$SCRIPT_DIR/rules/100500-ai_offensive_detector.xml" "$WAZUH_DIR/etc/rules/100500-ai_offensive_detector.xml"
  chown root:wazuh "$WAZUH_DIR/etc/rules/100500-ai_offensive_detector.xml" 2>/dev/null || true
  chmod 640 "$WAZUH_DIR/etc/rules/100500-ai_offensive_detector.xml"
else
  echo "Warning: $WAZUH_DIR/etc/rules not found. Copy rules manually." >&2
fi

echo "[3/5] Installing Wazuh v4 Active Response (ai-cognitive-tarpit.py)..."
if [[ -d "$WAZUH_DIR/active-response/bin" ]]; then
  cp "$SCRIPT_DIR/active-response/ai-cognitive-tarpit.py" "$WAZUH_DIR/active-response/bin/ai-cognitive-tarpit.py"
  chown root:wazuh "$WAZUH_DIR/active-response/bin/ai-cognitive-tarpit.py" 2>/dev/null || true
  chmod 750 "$WAZUH_DIR/active-response/bin/ai-cognitive-tarpit.py"
else
  echo "Warning: $WAZUH_DIR/active-response/bin not found. Copy active-response script manually." >&2
fi

echo "[4/5] Installing systemd service units..."
cp "$SCRIPT_DIR/wazuh-ai-detector.service" /etc/systemd/system/wazuh-ai-detector.service
cp "$SCRIPT_DIR/wazuh-ai-gateway.service" /etc/systemd/system/wazuh-ai-gateway.service
if [[ ! -f /etc/default/wazuh-ai-gateway ]]; then
  SECRET_HEX="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
  cat <<EOF >/etc/default/wazuh-ai-gateway
# Wazuh Cognitive Defense Gateway v1.0 Configuration
AI_GATEWAY_SECRET=$SECRET_HEX
AI_LISTEN_PORT=8080
AI_UPSTREAM_HOST=127.0.0.1
AI_UPSTREAM_PORT=3000
AI_APP_PROFILE=generic
AI_DECEPTION_MODE=polymorphic
AI_DEFENSE_MODE=passive
AI_TRUSTED_PROXIES=
EOF
  chmod 600 /etc/default/wazuh-ai-gateway
  echo "  -> Generated /etc/default/wazuh-ai-gateway with fresh random HMAC secret."
fi
systemctl daemon-reload

echo "[5/5] Done! Next steps:"
echo "  1. Edit /etc/default/wazuh-ai-gateway (set AI_UPSTREAM_PORT, AI_TRUSTED_PROXIES, and AI_DEFENSE_MODE=cognitive_tarpit when ready)."
echo "  2. Add <localfile> inputs and <active-response> block to /var/ossec/etc/ossec.conf (see README.md & docs/SOC_PLAYBOOK.md)."
echo "  3. Import wazuh-module/dashboards/ai_offensive_detector_dashboard.ndjson in Wazuh Dashboard -> Saved Objects."
echo "  4. Start services: systemctl enable --now wazuh-ai-detector wazuh-ai-gateway && systemctl restart wazuh-manager"
