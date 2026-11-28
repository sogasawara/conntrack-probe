#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ] || [ "$1" = "0" ]; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop conntrack-probe.service >/dev/null 2>&1 || true
    systemctl disable conntrack-probe.service >/dev/null 2>&1 || true
  fi
fi
