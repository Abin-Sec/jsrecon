#!/usr/bin/env sh
# Linux / macOS / WSL launcher for jsrecon.py
# Usage: ./jsrecon.sh -d example.com
DIR="$(cd "$(dirname "$0")" && pwd)"
for py in python3 python; do
  if command -v "$py" >/dev/null 2>&1; then exec "$py" "$DIR/jsrecon.py" "$@"; fi
done
echo "[-] Python 3 is required. Install it, e.g.: sudo apt install python3  |  brew install python" >&2
exit 1
