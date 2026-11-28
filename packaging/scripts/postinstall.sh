#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  if systemctl is-active --quiet conntrack-probe.service; then
    systemctl restart conntrack-probe.service >/dev/null 2>&1 || true
  fi
fi
