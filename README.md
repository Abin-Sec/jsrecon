# jsrecon

Automated recon pipeline that enumerates subdomains, finds live hosts, crawls URLs, extracts JavaScript files, scans them with nuclei exposure templates, and flags potentially sensitive files.

> ⚠️ **Only use against targets you are authorized to test** (e.g. in-scope bug bounty assets or your own infrastructure).

## Pipeline

```
subfinder → httpx → katana + gau → grep .js → nuclei (exposures)
                          └→ grep sensitive extensions
```

| Step | Tool | Output |
|------|------|--------|
| 1. Subdomain enumeration | subfinder | `subdomain.txt` |
| 2. Live host probing | httpx / httpx-toolkit | `subdomains_alive.txt` |
| 3. URL collection: live crawl + archives (Wayback, CommonCrawl, AlienVault OTX, urlscan) | katana + gau | `allurls.txt` |
| 4. JS file extraction | grep | `js.txt` |
| 5. Secret/exposure scan on JS | nuclei | `nuclei_js_results.txt` |
| 6. Sensitive file discovery | grep | `sensitive_files.txt` |

## Supported platforms

| OS | Works | How to run |
|----|-------|------------|
| Windows 10/11 (native) | ✅ | `jsrecon.bat -d example.com` or `python jsrecon.py -d example.com` |
| WSL (Ubuntu, Debian, Kali…) | ✅ | `./jsrecon.sh -d example.com` |
| Debian / Ubuntu / Kali / Arch / Fedora | ✅ | `./jsrecon.sh -d example.com` |
| macOS (Intel & Apple Silicon) | ✅ | `./jsrecon.sh -d example.com` |

The tool itself is `jsrecon.py`, written in Python with no extra packages. `jsrecon.sh` (Linux/macOS/WSL) and `jsrecon.bat` (Windows) are small launchers that find Python and run it.

## Requirements

- **Python 3.8+** (standard library only, no `pip install` needed)
  - Windows: install from [python.org](https://www.python.org/downloads/) and tick **"Add python.exe to PATH"**
  - Debian/Ubuntu/WSL: `sudo apt install python3`
  - macOS: preinstalled on recent versions, or `brew install python`
- **Internet access** on first run, to download Go and the tools

Everything else is **checked and installed automatically** on first run. No `sudo` or admin rights needed:

- **Go 1.24+**: if Go is missing or too old (e.g. Debian/Ubuntu's apt Go), the latest official Go is downloaded to `~/.local/go` (Linux/macOS) or `%LOCALAPPDATA%\jsrecon\go` (Windows)
- The tools in [`requirements.txt`](requirements.txt):
  - [subfinder](https://github.com/projectdiscovery/subfinder)
  - [httpx](https://github.com/projectdiscovery/httpx) (Kali's `httpx-toolkit` is used if present; the unrelated Python `httpx` CLI is detected and ignored)
  - [katana](https://github.com/projectdiscovery/katana)
  - [gau](https://github.com/lc/gau)
  - [nuclei](https://github.com/projectdiscovery/nuclei) + [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)

## Installation

**Linux / macOS / WSL**

```bash
git clone https://github.com/Abin-Sec/jsrecon.git
cd jsrecon
chmod +x jsrecon.sh jsrecon.py
```

**Windows (PowerShell or Command Prompt)**

```powershell
git clone https://github.com/Abin-Sec/jsrecon.git
cd jsrecon
```

No Git? Download the ZIP from GitHub (**Code → Download ZIP**) and extract it.

The first run installs Go and all tools, which can take 10–15 minutes (nuclei is a large build). The script adds them to its own `PATH`. To use the tools outside the script too:

- Linux/macOS/WSL: `echo 'export PATH=$HOME/.local/go/bin:$HOME/go/bin:$PATH' >> ~/.bashrc && source ~/.bashrc`
- Windows: add `%USERPROFILE%\go\bin` to your user `PATH` (Settings → System → About → Advanced system settings → Environment Variables)

## Usage

```bash
# Linux / macOS / WSL
./jsrecon.sh -d example.com

# Windows
jsrecon.bat -d example.com

# Any OS
python jsrecon.py -d example.com
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `-d` | Target(s), required. A root domain (`example.com`) gets full subdomain enumeration; a subdomain (`app.example.com`) is scanned on its own. Separate several targets with commas. URLs like `https://example.com/` are cleaned automatically | — |
| `-o` | Output directory | `recon_<domain>` |
| `-t` | Nuclei templates directory | auto-detected `<nuclei-templates>/http/exposures` |
| `-c` | Nuclei concurrency | `30` |
| `-h` | Show help | — |

### Examples

Shown with `./jsrecon.sh`; on Windows use `jsrecon.bat` with the same options.

```bash
# Whole domain: enumerate all subdomains
./jsrecon.sh -d example.com

# One subdomain only (subdomain enumeration is skipped)
./jsrecon.sh -d app.example.com

# Several targets at once (comma-separated, no spaces needed)
./jsrecon.sh -d app.example.com,app-2.example2.com

# Mix: enumerate example.com, plus scan one host from another domain
./jsrecon.sh -d example.com,api.other.com

# Custom output folder and templates path
./jsrecon.sh -d example.com -o results -t /opt/nuclei-templates/http/exposures/

# Higher nuclei concurrency
./jsrecon.sh -d example.com -c 50
```

### How targets are handled

| Target type | Example | Subdomain enumeration | Archive lookup (gau) |
|-------------|---------|-----------------------|----------------------|
| Root domain | `example.com`, `example.co.uk` | Yes (subfinder) | Domain + all subdomains |
| Subdomain | `app.example.com` | No | That host only |

The output folder is named after the first target, e.g. `recon_app.example.com`, or `recon_app.example.com_+1` when there are more targets. Use `-o` to choose your own.

## Configuration

Defaults at the top of `jsrecon.py` can be edited:

- `PORTS` — ports probed by httpx (`80,443,8080,8000,8888,8443,81,82,8081`)
- `HTTPX_THREADS` — httpx threads (`200`)
- `EXCLUDE_EXT` — file extensions skipped while crawling

Sensitive extensions matched: `txt log cache secret db backup yml json gz rar zip config`.

## Output structure

```
recon_example.com/
├── subdomain.txt
├── subdomains_alive.txt
├── katana_urls.txt
├── gau_urls.txt
├── allurls.txt
├── js.txt
├── nuclei_js_results.txt
├── sensitive_files.txt
└── *_errors.log        # tool errors (katana, gau, nuclei), for troubleshooting
```

## Troubleshooting

- **`python` opens the Microsoft Store on Windows**: install Python from python.org, or turn off the "App execution aliases" for python in Windows Settings.
- **`Permission denied` on Linux/macOS**: run `chmod +x jsrecon.sh jsrecon.py`.
- **`bad interpreter: /usr/bin/env: 'sh\r'`**: the launcher got Windows line endings. Fix with `sed -i 's/\r$//' jsrecon.sh`, or clone again with `git config --global core.autocrlf input`.
- **A step returns 0 results**: check the matching `*_errors.log` in the output folder.
- **Outdated nuclei templates**: run `nuclei -ut`.

## Disclaimer

This tool is intended for educational purposes and authorized security testing only. The author is not responsible for misuse or damage caused by this tool.
