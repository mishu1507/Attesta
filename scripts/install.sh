#!/usr/bin/env bash
set -euo pipefail

echo "=== Attesta Server Installer ==="

if command -v docker &>/dev/null && docker compose version &>/dev/null; then
  echo "Docker Compose detected. Starting Attesta stack..."
  docker compose up -d --build
  echo "Attesta UI:  http://localhost:8080"
  echo "Attesta API: http://localhost:8000/docs"
else
  echo "Docker not found. Installing Attesta CLI & API locally via pip..."
  python3 -m pip install --upgrade pip
  python3 -m pip install .
  echo "Run 'attesta ui --host 127.0.0.1 --port 8000' to start the server."
fi
