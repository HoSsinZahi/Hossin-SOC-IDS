#!/usr/bin/env bash

# start_ids.sh
# ------------
# Helper script to start the IDS on a Debian / Kali / Ubuntu VM.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${SCRIPT_DIR}/.."

cd "${PROJECT_ROOT}"

echo "[*] Starting Python IDS (requires sudo for raw packet capture)..."
sudo python3 main.py

