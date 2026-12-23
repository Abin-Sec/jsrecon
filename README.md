# jsrecon

Automated recon pipeline that enumerates subdomains, finds live hosts, crawls URLs, extracts JavaScript files, scans them with nuclei exposure templates, and flags potentially sensitive files.

> ⚠️ **Only use against targets you are authorized to test** (e.g. in-scope bug bounty assets or your own infrastructure).

## Pipeline

```
subfinder → httpx → katana → grep .js → nuclei (exposures)
                          └→ grep sensitive extensions
```

| Step | Tool | Output |
|------|------|--------|
| 1. Subdomain enumeration | subfinder | `subdomain.txt` |
| 2. Live host probing | httpx / httpx-toolkit | `subdomains_alive.txt` |
| 3. URL crawling (+ Wayback, CommonCrawl, AlienVault) | katana | `allurls.txt` |
| 4. JS file extraction | grep | `js.txt` |
| 5. Secret/exposure scan on JS | nuclei | `nuclei_js_results.txt` |
| 6. Sensitive file discovery | grep | `sensitive_files.txt` |

## Requirements

- Linux or macOS with `bash`
- [Go](https://go.dev/dl/) 1.22+ (installed automatically if missing via apt/dnf/pacman/brew)
- `sudo` access if Go needs to be installed

Tools listed in [`requirements.txt`](requirements.txt) are **checked and installed automatically** on first run:

- [subfinder](https://github.com/projectdiscovery/subfinder)
- [httpx](https://github.com/projectdiscovery/httpx) (Kali's `httpx-toolkit` is used if present)
- [katana](https://github.com/projectdiscovery/katana)
- [nuclei](https://github.com/projectdiscovery/nuclei) + [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)

## Installation

```bash
git clone https://github.com/Abin-Sec/jsrecon.git
cd jsrecon
chmod +x jsrecon.sh
```

Make sure `~/go/bin` is on your `PATH` (the script adds it for its own run):

```bash
echo 'export PATH=$PATH:$HOME/go/bin' >> ~/.bashrc && source ~/.bashrc
```

## Usage

```bash
./jsrecon.sh -d example.com
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `-d` | Target domain (required) | — |
| `-o` | Output directory | `recon_<domain>` |
| `-t` | Nuclei templates directory | `~/nuclei-templates/http/exposures/` |
| `-c` | Nuclei concurrency | `30` |
| `-h` | Show help | — |

### Examples

```bash
# Custom output folder and templates path
./jsrecon.sh -d example.com -o results -t /opt/nuclei-templates/http/exposures/

# Higher nuclei concurrency
./jsrecon.sh -d example.com -c 50
```

## Configuration

Defaults at the top of `jsrecon.sh` can be edited:

- `PORTS` — ports probed by httpx (`80,443,8080,8000,8888,8443,81,82,8081`)
- `HTTPX_THREADS` — httpx threads (`200`)

Sensitive extensions matched: `txt log cache secret db backup yml json gz rar zip config`.

## Output structure

```
recon_example.com/
├── subdomain.txt
├── subdomains_alive.txt
├── allurls.txt
├── js.txt
├── nuclei_js_results.txt
└── sensitive_files.txt
```

## Disclaimer

This tool is intended for educational purposes and authorized security testing only. The author is not responsible for misuse or damage caused by this tool.
