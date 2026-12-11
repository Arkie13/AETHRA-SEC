#!/usr/bin/env bash
# Install the AETHRA-SEC Snort 3 sensor on Kali/Debian. Run with sudo from
# this directory:   sudo bash install.sh
set -euo pipefail
cd "$(dirname "$0")"

install -m 644 aethra.lua           /etc/snort/aethra.lua
install -m 644 aethra-local.rules   /etc/snort/rules/aethra-local.rules
install -m 644 aethra-snort.service /etc/systemd/system/aethra-snort.service

echo "== config test =="
snort -T -q -c /etc/snort/aethra.lua 2>&1 | tail -5

systemctl daemon-reload
systemctl enable --now aethra-snort.service
sleep 3
systemctl --no-pager --lines=5 status aethra-snort.service | head -12
