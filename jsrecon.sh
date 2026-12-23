#!/usr/bin/env bash
# jsrecon.sh - subdomains -> live hosts -> URLs -> JS files -> nuclei exposures + sensitive files
# Usage: ./jsrecon.sh -d example.com [-o outdir] [-t templates_dir] [-c nuclei_concurrency]
set -euo pipefail

# ---------- defaults ----------
DOMAIN=""
OUTDIR=""
TEMPLATES="${HOME}/nuclei-templates/http/exposures/"
CONCURRENCY=30
PORTS="80,443,8080,8000,8888,8443,81,82,8081"
HTTPX_THREADS=200
REQ_FILE="$(dirname "$(readlink -f "$0")")/requirements.txt"

usage() { echo "Usage: $0 -d <domain> [-o outdir] [-t nuclei_templates_dir] [-c concurrency]"; exit 1; }
while getopts "d:o:t:c:h" opt; do
  case $opt in
    d) DOMAIN="$OPTARG" ;; o) OUTDIR="$OPTARG" ;;
    t) TEMPLATES="$OPTARG" ;; c) CONCURRENCY="$OPTARG" ;; *) usage ;;
  esac
done
[[ -z "$DOMAIN" ]] && usage
OUTDIR="${OUTDIR:-recon_${DOMAIN}}"
mkdir -p "$OUTDIR"

log() { echo -e "\e[1;32m[+]\e[0m $*"; }
err() { echo -e "\e[1;31m[-]\e[0m $*" >&2; }

# ---------- dependency check / install ----------
export PATH="$PATH:$HOME/go/bin:/usr/local/go/bin"

ensure_go() {
  command -v go >/dev/null && return
  log "Go not found, installing..."
  if command -v apt-get >/dev/null; then sudo apt-get update -y && sudo apt-get install -y golang-go git
  elif command -v dnf >/dev/null; then sudo dnf install -y golang git
  elif command -v pacman >/dev/null; then sudo pacman -Sy --noconfirm go git
  elif command -v brew >/dev/null; then brew install go git
  else err "Install Go manually: https://go.dev/dl/"; exit 1; fi
}

# httpx may be installed as httpx-toolkit (Kali) or httpx (go install)
HTTPX=""
resolve_httpx() {
  if command -v httpx-toolkit >/dev/null; then HTTPX=httpx-toolkit
  elif command -v httpx >/dev/null && httpx -version 2>&1 | grep -qi projectdiscovery; then HTTPX=httpx
  fi
}

install_tools() {
  grep -vE '^\s*(#|$)' "$REQ_FILE" | while IFS='|' read -r tool pkg; do
    tool="$(echo "$tool" | xargs)"; pkg="$(echo "$pkg" | xargs)"
    if [[ "$tool" == "httpx" ]]; then resolve_httpx; [[ -n "$HTTPX" ]] && continue
    elif command -v "$tool" >/dev/null; then continue; fi
    ensure_go
    log "Installing $tool ..."
    go install -v "$pkg" || { err "Failed to install $tool"; exit 1; }
  done
  resolve_httpx
  [[ -z "$HTTPX" ]] && { err "httpx not available"; exit 1; }
}

ensure_templates() {
  if [[ ! -d "$TEMPLATES" ]]; then
    log "Nuclei templates not found at $TEMPLATES, downloading..."
    nuclei -update-templates -silent || true
    TEMPLATES="${HOME}/nuclei-templates/http/exposures/"
    [[ -d "$TEMPLATES" ]] || { err "Templates still missing: $TEMPLATES"; exit 1; }
  fi
}

[[ -f "$REQ_FILE" ]] || { err "requirements.txt not found next to script"; exit 1; }
install_tools
ensure_templates

# ---------- pipeline ----------
cd "$OUTDIR"

log "1/6 Subdomain enumeration (subfinder)"
subfinder -d "$DOMAIN" -all -recursive -silent | sort -u > subdomain.txt
log "    $(wc -l < subdomain.txt) subdomains"

log "2/6 Probing live hosts ($HTTPX)"
"$HTTPX" -l subdomain.txt -ports "$PORTS" -threads "$HTTPX_THREADS" -silent > subdomains_alive.txt
log "    $(wc -l < subdomains_alive.txt) live hosts"

log "3/6 Crawling URLs (katana)"
katana -list subdomains_alive.txt -silent \
  -ps -pss waybackarchive,commoncrawl,alienvault \
  -kf -jc -fx \
  -ef woff,css,png,svg,jpg,woff2,jpeg,gif | sort -u > allurls.txt
log "    $(wc -l < allurls.txt) URLs"

log "4/6 Extracting JS files"
grep -E '\.js(\?|$)' allurls.txt | sort -u > js.txt || true
log "    $(wc -l < js.txt) JS files"

log "5/6 Nuclei exposure scan on JS files"
if [[ -s js.txt ]]; then
  nuclei -l js.txt -t "$TEMPLATES" -c "$CONCURRENCY" -o nuclei_js_results.txt || true
else
  log "    no JS files, skipping"
fi

log "6/6 Searching for sensitive file extensions"
grep -E '\.(txt|log|cache|secret|db|backup|yml|json|gz|rar|zip|config)(\?|$)' allurls.txt \
  | sort -u > sensitive_files.txt || true
log "    $(wc -l < sensitive_files.txt) potential sensitive files"

log "Done. Results in: $(pwd)"
