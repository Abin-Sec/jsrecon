#!/usr/bin/env bash
# jsrecon.sh - subdomains -> live hosts -> URLs -> JS files -> nuclei exposures + sensitive files
# Usage: ./jsrecon.sh -d example.com [-o outdir] [-t templates_dir] [-c nuclei_concurrency]
#        ./jsrecon.sh -d app.example.com                     (subdomain only, no enumeration)
#        ./jsrecon.sh -d app.example.com,api.example2.com    (several targets, comma-separated)
set -euo pipefail

# ---------- defaults ----------
DOMAIN=""
OUTDIR=""
TEMPLATES="${HOME}/nuclei-templates/http/exposures/"
CONCURRENCY=30
PORTS="80,443,8080,8000,8888,8443,81,82,8081"
HTTPX_THREADS=200
REQ_FILE="$(dirname "$(readlink -f "$0")")/requirements.txt"

usage() {
  echo "Usage: $0 -d <domain|subdomain>[,<domain|subdomain>...] [-o outdir] [-t nuclei_templates_dir] [-c concurrency]"
  echo "  Root domain (example.com)     -> full subdomain enumeration"
  echo "  Subdomain (app.example.com)   -> scans only that host"
  exit 1
}
while getopts "d:o:t:c:h" opt; do
  case $opt in
    d) DOMAIN="$OPTARG" ;; o) OUTDIR="$OPTARG" ;;
    t) TEMPLATES="$OPTARG" ;; c) CONCURRENCY="$OPTARG" ;; *) usage ;;
  esac
done
[[ -z "$DOMAIN" ]] && usage
# common two-part public suffixes (example.co.uk is a root domain, not a subdomain)
TWO_PART_SUFFIXES=" co.uk org.uk ac.uk gov.uk me.uk com.au net.au org.au edu.au gov.au co.in net.in org.in gov.in ac.in co.nz org.nz co.jp ne.jp or.jp co.kr co.za com.br com.mx com.ar com.cn com.hk com.sg com.my com.tr com.sa com.eg co.id co.il co.th com.ph com.pk com.ng com.vn "

normalize() { echo "$1" | sed -E 's#^[a-zA-Z]+://##; s#[/?].*$##; s#:[0-9]+$##; s#^\*\.##; s#\.$##' | tr 'A-Z' 'a-z'; }
is_root_domain() {
  local d="$1" labels last2
  labels="$(awk -F. '{print NF}' <<<"$d")"
  last2="$(awk -F. '{print $(NF-1)"."$NF}' <<<"$d")"
  (( labels == 2 )) && return 0
  (( labels == 3 )) && [[ "$TWO_PART_SUFFIXES" == *" $last2 "* ]] && return 0
  return 1
}

ROOT_DOMAINS=()   # get subfinder enumeration
SUBDOMAINS=()     # scanned as-is
IFS=',' read -ra RAW_TARGETS <<<"$DOMAIN"
for raw in "${RAW_TARGETS[@]}"; do
  t="$(normalize "$(echo "$raw" | xargs)")"
  [[ -z "$t" ]] && continue
  [[ "$t" =~ ^[a-z0-9.-]+\.[a-z]{2,}$ ]] || { echo "Invalid domain: $t"; exit 1; }
  if is_root_domain "$t"; then ROOT_DOMAINS+=("$t"); else SUBDOMAINS+=("$t"); fi
done
ALL_TARGETS=("${ROOT_DOMAINS[@]}" "${SUBDOMAINS[@]}")
(( ${#ALL_TARGETS[@]} > 0 )) || usage
if (( ${#ALL_TARGETS[@]} == 1 )); then NAME="${ALL_TARGETS[0]}"
else NAME="${ALL_TARGETS[0]}_+$(( ${#ALL_TARGETS[@]} - 1 ))"; fi
OUTDIR="${OUTDIR:-recon_${NAME}}"
mkdir -p "$OUTDIR"

log() { echo -e "\e[1;32m[+]\e[0m $*"; }
err() { echo -e "\e[1;31m[-]\e[0m $*" >&2; }

# ---------- dependency check / install ----------
GOBIN_DIR="$(go env GOPATH 2>/dev/null || echo "$HOME/go")/bin"
LOCAL_GO="$HOME/.local/go"
# our Go tools first so they win over same-named binaries (e.g. Python httpx)
export PATH="$LOCAL_GO/bin:$HOME/go/bin:$GOBIN_DIR:$PATH"
MIN_GO_MINOR=24

go_ok() {
  command -v go >/dev/null || return 1
  local v; v="$(go env GOVERSION 2>/dev/null | sed -E 's/^go1\.([0-9]+).*/\1/')"
  [[ "$v" =~ ^[0-9]+$ ]] && (( v >= MIN_GO_MINOR ))
}

ensure_go() {
  go_ok && return
  log "Go >= 1.$MIN_GO_MINOR not found, installing latest Go to $LOCAL_GO ..."
  local os arch ver
  os="$(uname -s | tr 'A-Z' 'a-z')"
  case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; armv*) arch=armv6l ;; *) err "Unsupported arch"; exit 1 ;; esac
  ver="$(curl -fsSL 'https://go.dev/VERSION?m=text' | head -1)"
  rm -rf "$LOCAL_GO"; mkdir -p "$HOME/.local"
  curl -fsSL "https://go.dev/dl/${ver}.${os}-${arch}.tar.gz" | tar -xz -C "$HOME/.local"
  hash -r
  go_ok || { err "Go install failed"; exit 1; }
  log "Installed $(go version)"
}

is_pd_httpx() { "$1" -version 2>&1 | grep -qi 'projectdiscovery\|current version'; }
HTTPX=""
resolve_httpx() {
  HTTPX=""
  if command -v httpx-toolkit >/dev/null; then HTTPX=httpx-toolkit; return; fi
  for c in "$HOME/go/bin/httpx" "$GOBIN_DIR/httpx" "$(command -v httpx || true)"; do
    [[ -x "$c" ]] && is_pd_httpx "$c" && { HTTPX="$c"; return 0; }
  done
  return 0
}

install_tools() {
  local tool pkg
  while IFS='|' read -r tool pkg; do
    tool="$(echo "$tool" | xargs)"; pkg="$(echo "$pkg" | xargs)"
    if [[ "$tool" == "httpx" ]]; then resolve_httpx; [[ -n "$HTTPX" ]] && continue
    elif command -v "$tool" >/dev/null; then continue; fi
    ensure_go
    log "Installing $tool ..."
    GOTOOLCHAIN=auto go install "$pkg" || { err "Failed to install $tool"; exit 1; }
    hash -r
  done < <(grep -vE '^\s*(#|$)' "$REQ_FILE")
  resolve_httpx
  [[ -n "$HTTPX" ]] || { err "ProjectDiscovery httpx not available"; exit 1; }
}

ensure_templates() {
  if [[ ! -d "$TEMPLATES" ]]; then
    log "Nuclei templates not found at $TEMPLATES, downloading..."
    nuclei -update-templates -silent >/dev/null 2>&1 || nuclei -ut >/dev/null 2>&1 || true
    local t
    for t in "$HOME/nuclei-templates" "$HOME/.local/nuclei-templates"; do
      [[ -d "$t/http/exposures" ]] && { TEMPLATES="$t/http/exposures/"; break; }
    done
    [[ -d "$TEMPLATES" ]] || { err "Templates still missing: $TEMPLATES"; exit 1; }
  fi
}

[[ -f "$REQ_FILE" ]] || { err "requirements.txt not found next to script"; exit 1; }
install_tools
ensure_templates

# ---------- pipeline ----------
cd "$OUTDIR"

if (( ${#ROOT_DOMAINS[@]} > 0 )); then
  log "1/6 Subdomain enumeration (subfinder: ${ROOT_DOMAINS[*]})"
  printf '%s\n' "${ROOT_DOMAINS[@]}" > roots.txt
  subfinder -dL roots.txt -all -recursive -silent 2>/dev/null > subfinder_out.txt || true
else
  log "1/6 Subdomain enumeration skipped (subdomain target only)"
  : > subfinder_out.txt
fi
# include every target itself (root domains + given subdomains)
{ cat subfinder_out.txt; printf '%s\n' "${ALL_TARGETS[@]}"; } | sort -u > subdomain.txt
log "    $(wc -l < subdomain.txt) hosts to probe"

log "2/6 Probing live hosts ($HTTPX)"
"$HTTPX" -l subdomain.txt -ports "$PORTS" -threads "$HTTPX_THREADS" -silent > subdomains_alive.txt
log "    $(wc -l < subdomains_alive.txt) live hosts"

log "3/6 Collecting URLs (katana live crawl + gau archives)"
# active crawl of live hosts (failures here must not stop the pipeline)
katana -list subdomains_alive.txt -silent -d 3 \
  -kf all -jc -fx \
  -ef woff,css,png,svg,jpg,woff2,jpeg,gif > katana_urls.txt 2>katana_errors.log \
  || err "    katana exited with errors (see katana_errors.log), continuing"
# passive: Wayback Machine, CommonCrawl, AlienVault OTX (+ urlscan)
# root domains include their subdomains (--subs); subdomain targets cover only that host
: > gau_urls.txt; : > gau_errors.log
GAU_OPTS=(--threads 5 --timeout 60 --providers wayback,commoncrawl,otx,urlscan --blacklist woff,css,png,svg,jpg,woff2,jpeg,gif)
for t in "${ROOT_DOMAINS[@]}"; do
  gau --subs "${GAU_OPTS[@]}" "$t" >> gau_urls.txt 2>>gau_errors.log \
    || err "    gau failed for $t (see gau_errors.log), continuing"
done
for t in "${SUBDOMAINS[@]}"; do
  gau "${GAU_OPTS[@]}" "$t" >> gau_urls.txt 2>>gau_errors.log \
    || err "    gau failed for $t (see gau_errors.log), continuing"
done
cat katana_urls.txt gau_urls.txt | sort -u > allurls.txt
log "    $(wc -l < katana_urls.txt) crawled + $(wc -l < gau_urls.txt) archived = $(wc -l < allurls.txt) unique URLs"

log "4/6 Extracting JS files"
grep -E '\.js(\?|$)' allurls.txt | sort -u > js.txt || true
log "    $(wc -l < js.txt) JS files"

log "5/6 Nuclei exposure scan on JS files"
if [[ -s js.txt ]]; then
  # -silent: print findings only (no banner / [INF] lines); -duc: skip update check
  nuclei -l js.txt -t "$TEMPLATES" -c "$CONCURRENCY" -silent -duc \
    -o nuclei_js_results.txt 2>nuclei_errors.log || true
  touch nuclei_js_results.txt
  log "    $(wc -l < nuclei_js_results.txt) findings (saved to nuclei_js_results.txt)"
else
  log "    no JS files, skipping"
fi

log "6/6 Searching for sensitive file extensions"
grep -E '\.(txt|log|cache|secret|db|backup|yml|json|gz|rar|zip|config)(\?|$)' allurls.txt \
  | sort -u > sensitive_files.txt || true
log "    $(wc -l < sensitive_files.txt) potential sensitive files"

log "Done. Results in: $(pwd)"
