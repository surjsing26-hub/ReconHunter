#!/usr/bin/env bash
set -euo pipefail

# Installs external Go-based recon binaries used by ReconHunter inside WSL/Linux.
if ! command -v go >/dev/null 2>&1; then
  echo "Go is required to install subfinder, dnsx, httpx-toolkit, gau, katana, and nuclei."
  echo "Install Go 1.22+ first (e.g. sudo apt update && sudo apt install -y golang-go)."
  exit 1
fi

GOBIN_DIR="$(go env GOPATH)/bin"
export PATH="$PATH:$GOBIN_DIR"

echo "[*] Installing subfinder..."
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

echo "[*] Installing dnsx..."
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest

if ! command -v httpx-toolkit >/dev/null 2>&1; then
  echo "[*] Installing ProjectDiscovery httpx and aliasing as httpx-toolkit..."
  go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
  if [ -x "$GOBIN_DIR/httpx" ] && [ ! -e "$GOBIN_DIR/httpx-toolkit" ]; then
    ln -sf "$GOBIN_DIR/httpx" "$GOBIN_DIR/httpx-toolkit"
  fi
else
  echo "[*] httpx-toolkit already present: $(command -v httpx-toolkit)"
fi

echo "[*] Installing katana..."
go install -v github.com/projectdiscovery/katana/cmd/katana@latest

echo "[*] Installing gau..."
go install -v github.com/lc/gau/v2/cmd/gau@latest

echo "[*] Installing nuclei..."
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

echo "[+] Done! ReconHunter automatically checks $GOBIN_DIR even if not on PATH."
echo "[+] Verify setup with: reconhunter doctor"
