#!/usr/bin/env bash
set -euo pipefail

# Install lightweight pure-Go dialtone-earth cloud origin + test runner on any Google VM
# (vm-us, vm-eu, vm-asia). Uses ~15 MiB RAM (fits comfortably on 953 MiB e2-micro VMs)
# with zero Node.js, Vite, or workstation (legion/rosie/build-1) dependencies.
#
# Preferred entry point (no SSH, secrets never printed):
#   dialtone-earth tunnel on --node vm-us      # embeds and runs this script over the mesh
#   dialtone-earth tunnel off --node vm-us [--all] [--purge]
#
# Manual usage:
#   DIALTONE_EARTH_BIN="$HOME/bin/dialtone-earth" \
#   MESH_ORIGIN_TOKEN_FILE="$HOME/.dialtone-earth/mesh-origin.token" \
#   ./install-cloud-origin.sh
#
# INSTALL_ORIGIN=0 skips the origin service section (connector-only update).
#
# Optional Cloudflare Named Tunnel replica connector (if CLOUDFLARE_TUNNEL_TOKEN_FILE is set):
#   Installs/updates a cloudflared systemd service for the shared metal tunnel; the Worker's
#   METAL_ORIGIN VPC service reaches 127.0.0.1:8795 on whichever replica Cloudflare picks.
#   Running the same tunnel token on several hosts adds replicas (HA; Cloudflare routes each
#   request to the geographically closest replica, it does not round-robin).

BIN_PATH="${DIALTONE_EARTH_BIN:-$HOME/bin/dialtone-earth}"
DATA_DIR="${DIALTONE_EARTH_DATA_DIR:-$HOME/.dialtone-earth}"
TOKEN_FILE="${MESH_ORIGIN_TOKEN_FILE:-$DATA_DIR/mesh-origin.token}"
LIVE_TOKEN_FILE="${LIVE_CONTROL_TOKEN_FILE:-$DATA_DIR/live-control.token}"
LISTEN_ADDR="${CLOUD_ORIGIN_LISTEN:-127.0.0.1:8795}"
MESH_ORIGIN="${DIALTONE_MESH_ORIGIN:-http://127.0.0.1:8788}"
DIAG_INTERVAL="${CLOUD_DIAG_INTERVAL:-10m}"
PUBLISH_URL="${CLOUD_PUBLISH_URL:-https://test.dialtone.earth}"
CLOUD_NODES="${CLOUD_FLEET_NODES:-vm-us,vm-eu,vm-asia}"
SERVICE_USER="${SUDO_USER:-${USER:-$(id -un)}}"
INSTALL_ORIGIN="${INSTALL_ORIGIN:-1}"

if [ "$INSTALL_ORIGIN" != "0" ]; then
  if [ ! -x "$BIN_PATH" ]; then
    echo "error: dialtone-earth binary not found or not executable at $BIN_PATH" >&2
    echo "hint: distribute it via 'dialtone blob share' + 'dialtone blob pull' on the metal channel" >&2
    exit 1
  fi

  mkdir -p "$DATA_DIR"
  chmod 700 "$DATA_DIR"

  if [ ! -s "$TOKEN_FILE" ]; then
    echo "error: MESH_ORIGIN_TOKEN file missing or empty at $TOKEN_FILE" >&2
    exit 1
  fi
  chmod 600 "$TOKEN_FILE"

  PUBLISH_ARGS=""
  if [ -s "$LIVE_TOKEN_FILE" ]; then
    chmod 600 "$LIVE_TOKEN_FILE"
    PUBLISH_ARGS="--publish-url $PUBLISH_URL --publish-live --live-token-file $LIVE_TOKEN_FILE"
  fi

  SERVICE_FILE="/etc/systemd/system/dialtone-earth-cloud.service"
  echo "Installing $SERVICE_FILE (user=$SERVICE_USER, listen=$LISTEN_ADDR)..."
  sudo tee "$SERVICE_FILE" >/dev/null <<UNIT
[Unit]
Description=Dialtone Earth Cloud Origin & Diagnostic Runner (pure Go, GCP VM)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
WorkingDirectory=$DATA_DIR
ExecStart=$BIN_PATH cloud serve --listen $LISTEN_ADDR --mesh-origin $MESH_ORIGIN --token-file $TOKEN_FILE --data-dir $DATA_DIR --nodes $CLOUD_NODES --diag-interval $DIAG_INTERVAL $PUBLISH_ARGS
Restart=always
RestartSec=3
MemoryMax=128M
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT

  sudo systemctl daemon-reload
  sudo systemctl enable dialtone-earth-cloud.service >/dev/null 2>&1
  sudo systemctl restart dialtone-earth-cloud.service
  sudo systemctl --no-pager --lines=0 status dialtone-earth-cloud.service || true
  echo "Installed dialtone-earth-cloud.service cleanly on $(hostname)."
fi

# Optional: install the Cloudflare Named Tunnel replica connector (cloudflared) for the metal tunnel.
TUNNEL_TOKEN_FILE="${CLOUDFLARE_TUNNEL_TOKEN_FILE:-}"
CLOUDFLARED_BIN="${CLOUDFLARED_BIN:-$HOME/bin/cloudflared}"
if [ -n "$TUNNEL_TOKEN_FILE" ] && [ -s "$TUNNEL_TOKEN_FILE" ]; then
  chmod 600 "$TUNNEL_TOKEN_FILE"
  if [ ! -x "$CLOUDFLARED_BIN" ]; then
    echo "error: cloudflared binary not found at $CLOUDFLARED_BIN (dialtone-earth tunnel on downloads it)" >&2
    exit 1
  fi
  CF_SERVICE="/etc/systemd/system/cloudflared-dialtone.service"
  echo "Installing $CF_SERVICE (replica connector for $(hostname))..."
  # --token-file keeps the tunnel token out of the process list and the unit file.
  sudo tee "$CF_SERVICE" >/dev/null <<UNIT
[Unit]
Description=Cloudflare Tunnel replica connector for Dialtone Earth metal origin (GCP VM)
After=network-online.target dialtone-earth-cloud.service
Wants=network-online.target dialtone-earth-cloud.service

[Service]
Type=simple
User=$SERVICE_USER
ExecStart=$CLOUDFLARED_BIN tunnel --no-autoupdate run --token-file $TUNNEL_TOKEN_FILE
Restart=always
RestartSec=3
MemoryMax=128M
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT
  sudo systemctl daemon-reload
  sudo systemctl enable cloudflared-dialtone.service >/dev/null 2>&1
  sudo systemctl restart cloudflared-dialtone.service
  sudo systemctl --no-pager --lines=0 status cloudflared-dialtone.service || true
  echo "Installed cloudflared-dialtone.service cleanly on $(hostname)."
fi
