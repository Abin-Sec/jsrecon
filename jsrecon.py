#!/usr/bin/env python3
"""
jsrecon - subdomains -> live hosts -> URLs -> JS files -> nuclei exposures + sensitive files

Cross-platform (Windows, WSL, Linux, macOS). Python 3.8+ standard library only.

Usage:
  python jsrecon.py -d example.com                          full subdomain enumeration
  python jsrecon.py -d app.example.com                      that subdomain only
  python jsrecon.py -d app.example.com,api.example2.com     several targets
  options: -o outdir  -t nuclei_templates_dir  -c nuclei_concurrency
"""
import argparse
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

# ---------- defaults ----------
PORTS = "80,443,8080,8000,8888,8443,81,82,8081"
HTTPX_THREADS = "200"
MIN_GO_MINOR = 24
EXCLUDE_EXT = "woff,css,png,svg,jpg,woff2,jpeg,gif"
JS_RE = re.compile(r"\.js(\?|$)", re.I)
SENSITIVE_RE = re.compile(r"\.(txt|log|cache|secret|db|backup|yml|json|gz|rar|zip|config)(\?|$)", re.I)
TWO_PART_SUFFIXES = set(
    "co.uk org.uk ac.uk gov.uk me.uk com.au net.au org.au edu.au gov.au co.in net.in org.in "
    "gov.in ac.in co.nz org.nz co.jp ne.jp or.jp co.kr co.za com.br com.mx com.ar com.cn com.hk "
    "com.sg com.my com.tr com.sa com.eg co.id co.il co.th com.ph com.pk com.ng com.vn".split()
)

IS_WIN = os.name == "nt"
SCRIPT_DIR = Path(__file__).resolve().parent
REQ_FILE = SCRIPT_DIR / "requirements.txt"
HOME = Path.home()
LOCAL_GO = (Path(os.environ.get("LOCALAPPDATA", HOME)) / "jsrecon" / "go") if IS_WIN else HOME / ".local" / "go"

# ---------- output helpers ----------
if IS_WIN:
    os.system("")  # enables ANSI colors in Windows 10+ consoles
GREEN, RED, RESET = "\033[1;32m", "\033[1;31m", "\033[0m"


def log(msg):
    print(f"{GREEN}[+]{RESET} {msg}", flush=True)


def err(msg):
    print(f"{RED}[-]{RESET} {msg}", file=sys.stderr, flush=True)


def die(msg):
    err(msg)
    sys.exit(1)


def count(path):
    p = Path(path)
    if not p.exists():
        return 0
    with open(p, encoding="utf-8", errors="ignore") as f:
        return sum(1 for line in f if line.strip())


def read_lines(path):
    p = Path(path)
    if not p.exists():
        return []
    with open(p, encoding="utf-8", errors="ignore") as f:
        return [l.strip() for l in f if l.strip()]


def write_lines(path, lines):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for l in lines:
            f.write(l + "\n")


def run(cmd, stdout=None, stderr=None, env=None):
    """Run a command; never raises on non-zero exit. Returns exit code."""
    out = open(stdout, "w", encoding="utf-8") if stdout else subprocess.DEVNULL
    errf = open(stderr, "w", encoding="utf-8") if stderr else subprocess.DEVNULL
    try:
        return subprocess.call(cmd, stdout=out, stderr=errf, stdin=subprocess.DEVNULL, env=env)
    except FileNotFoundError:
        return 127
    finally:
        if stdout:
            out.close()
        if stderr:
            errf.close()


def capture(cmd, env=None):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60,
                           stdin=subprocess.DEVNULL, errors="ignore")
        return r.stdout + r.stderr
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


# ---------- target parsing ----------
def normalize(raw):
    t = raw.strip().lower()
    t = re.sub(r"^[a-z]+://", "", t)
    t = re.sub(r"[/?#].*$", "", t)
    t = re.sub(r":\d+$", "", t)
    t = re.sub(r"^\*\.", "", t)
    return t.rstrip(".")


def is_root_domain(d):
    labels = d.split(".")
    if len(labels) == 2:
        return True
    return len(labels) == 3 and ".".join(labels[-2:]) in TWO_PART_SUFFIXES


def parse_targets(arg):
    roots, subs = [], []
    for raw in arg.split(","):
        t = normalize(raw)
        if not t:
            continue
        if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", t):
            die(f"Invalid domain: {t}")
        (roots if is_root_domain(t) else subs).append(t)
    roots, subs = list(dict.fromkeys(roots)), list(dict.fromkeys(subs))
    if not roots and not subs:
        die("No valid targets given")
    return roots, subs


# ---------- dependency check / install ----------
def setup_path():
    gopath = capture(["go", "env", "GOPATH"]).strip().splitlines()
    dirs = [LOCAL_GO / "bin", HOME / "go" / "bin"]
    if gopath and gopath[0] and os.path.isdir(gopath[0]):
        dirs.append(Path(gopath[0]) / "bin")
    # our Go tools first so they win over same-named binaries (e.g. Python httpx)
    os.environ["PATH"] = os.pathsep.join(str(d) for d in dirs) + os.pathsep + os.environ.get("PATH", "")


def go_minor():
    m = re.search(r"go1\.(\d+)", capture(["go", "env", "GOVERSION"]))
    return int(m.group(1)) if m else -1


def ensure_go():
    if shutil.which("go") and go_minor() >= MIN_GO_MINOR:
        return
    log(f"Go >= 1.{MIN_GO_MINOR} not found, installing latest Go to {LOCAL_GO} ...")
    goos = {"windows": "windows", "linux": "linux", "darwin": "darwin"}.get(platform.system().lower())
    machine = platform.machine().lower()
    goarch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64",
              "i386": "386", "i686": "386", "x86": "386", "armv7l": "armv6l", "armv6l": "armv6l"}.get(machine)
    if not goos or not goarch:
        die(f"Unsupported OS/arch: {platform.system()}/{machine}. Install Go manually: https://go.dev/dl/")
    with urllib.request.urlopen("https://go.dev/dl/?mode=json", timeout=60) as r:
        releases = json.load(r)
    files = [f for f in releases[0]["files"] if f["os"] == goos and f["arch"] == goarch and f["kind"] == "archive"]
    if not files:
        die("No Go download found for this platform")
    url = "https://go.dev/dl/" + files[0]["filename"]
    with urllib.request.urlopen(url, timeout=600) as r:
        data = r.read()
    if LOCAL_GO.exists():
        shutil.rmtree(LOCAL_GO)
    LOCAL_GO.parent.mkdir(parents=True, exist_ok=True)
    if url.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            z.extractall(LOCAL_GO.parent)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            if hasattr(tarfile, "data_filter"):
                t.extractall(LOCAL_GO.parent, filter="data")
            else:
                t.extractall(LOCAL_GO.parent)
    if go_minor() < MIN_GO_MINOR:
        die("Go install failed")
    log("Installed " + capture(["go", "version"]).strip())


def is_pd_httpx(path):
    out = capture([path, "-version"]).lower()
    return "projectdiscovery" in out or "current version" in out


def resolve_httpx():
    toolkit = shutil.which("httpx-toolkit")
    if toolkit:
        return toolkit
    exe = "httpx.exe" if IS_WIN else "httpx"
    candidates = [str(LOCAL_GO / "bin" / exe), str(HOME / "go" / "bin" / exe), shutil.which("httpx")]
    for c in candidates:
        if c and os.path.isfile(c) and is_pd_httpx(c):
            return c
    return None


def install_tools():
    if not REQ_FILE.exists():
        die("requirements.txt not found next to script")
    tools = {}
    for line in REQ_FILE.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "|" not in line:
            continue
        name, pkg = (x.strip() for x in line.split("|", 1))
        found = resolve_httpx() if name == "httpx" else shutil.which(name)
        if not found:
            ensure_go()
            log(f"Installing {name} ...")
            env = dict(os.environ, GOTOOLCHAIN="auto")
            if subprocess.call(["go", "install", pkg], env=env) != 0:
                die(f"Failed to install {name}")
            found = resolve_httpx() if name == "httpx" else shutil.which(name)
            if not found:
                die(f"{name} installed but not found on PATH")
        tools[name] = found
    return tools


def template_dirs():
    """Candidate nuclei-templates roots, including the one nuclei's own config points to."""
    dirs = []
    cfg_roots = [HOME / ".config" / "nuclei"]
    if os.environ.get("XDG_CONFIG_HOME"):
        cfg_roots.insert(0, Path(os.environ["XDG_CONFIG_HOME"]) / "nuclei")
    if IS_WIN and os.environ.get("APPDATA"):
        cfg_roots.append(Path(os.environ["APPDATA"]) / "nuclei")
    for c in cfg_roots:
        try:
            d = json.loads((c / ".templates-config.json").read_text()).get("nuclei-templates-directory")
            if d:
                dirs.append(Path(d))
        except (OSError, ValueError):
            pass
    return dirs + [HOME / "nuclei-templates", HOME / ".local" / "nuclei-templates"]


def find_exposures():
    for base in template_dirs():
        exp = base / "http" / "exposures"
        if exp.is_dir():
            return str(exp)
    return None


def ensure_templates(nuclei, templates, custom):
    if templates and Path(templates).is_dir():
        return templates
    if custom:
        die(f"Templates directory not found: {templates}")
    found = find_exposures()
    if found:
        return found
    log("Nuclei templates not found, downloading...")
    run([nuclei, "-ut"])
    found = find_exposures()
    if not found:
        die("Nuclei templates still missing; run: nuclei -ut")
    return found


# ---------- pipeline ----------
def main():
    ap = argparse.ArgumentParser(description="JS recon pipeline (subfinder, httpx, katana, gau, nuclei)")
    ap.add_argument("-d", required=True, metavar="TARGETS",
                    help="root domain (enumerated) or subdomain (scanned alone); comma-separate several")
    ap.add_argument("-o", metavar="OUTDIR", help="output directory (default recon_<target>)")
    ap.add_argument("-t", metavar="TEMPLATES", default=None,
                    help="nuclei templates directory (default: <nuclei-templates>/http/exposures, auto-detected)")
    ap.add_argument("-c", metavar="N", default="30", help="nuclei concurrency (default 30)")
    a = ap.parse_args()

    roots, subs = parse_targets(a.d)
    targets = roots + subs
    name = targets[0] if len(targets) == 1 else f"{targets[0]}_+{len(targets) - 1}"
    outdir = Path(a.o or f"recon_{name}").resolve()
    outdir.mkdir(parents=True, exist_ok=True)

    setup_path()
    tools = install_tools()
    templates = ensure_templates(tools["nuclei"], a.t, custom=a.t is not None)
    os.chdir(outdir)

    # 1. subdomains
    if roots:
        log(f"1/6 Subdomain enumeration (subfinder: {' '.join(roots)})")
        write_lines("roots.txt", roots)
        run([tools["subfinder"], "-dL", "roots.txt", "-all", "-recursive", "-silent"], stdout="subfinder_out.txt")
    else:
        log("1/6 Subdomain enumeration skipped (subdomain target only)")
    hosts = sorted(set(read_lines("subfinder_out.txt") + targets))
    write_lines("subdomain.txt", hosts)
    log(f"    {len(hosts)} hosts to probe")

    # 2. live hosts
    log(f"2/6 Probing live hosts ({Path(tools['httpx']).name})")
    run([tools["httpx"], "-l", "subdomain.txt", "-ports", PORTS, "-threads", HTTPX_THREADS, "-silent"],
        stdout="subdomains_alive.txt")
    log(f"    {count('subdomains_alive.txt')} live hosts")

    # 3. URLs
    log("3/6 Collecting URLs (katana live crawl + gau archives)")
    if count("subdomains_alive.txt"):
        rc = run([tools["katana"], "-list", "subdomains_alive.txt", "-silent", "-d", "3", "-kf", "all",
                  "-jc", "-fx", "-ef", EXCLUDE_EXT], stdout="katana_urls.txt", stderr="katana_errors.log")
        if rc != 0:
            err("    katana exited with errors (see katana_errors.log), continuing")
    else:
        write_lines("katana_urls.txt", [])
    gau_urls = []
    gau_opts = ["--threads", "5", "--timeout", "60", "--providers", "wayback,commoncrawl,otx,urlscan",
                "--blacklist", EXCLUDE_EXT]
    # root domains include their subdomains (--subs); subdomain targets cover only that host
    for t, extra in [(r, ["--subs"]) for r in roots] + [(s, []) for s in subs]:
        rc = run([tools["gau"]] + extra + gau_opts + [t], stdout="gau_tmp.txt", stderr="gau_errors.log")
        if rc != 0:
            err(f"    gau failed for {t} (see gau_errors.log), continuing")
        gau_urls += read_lines("gau_tmp.txt")
    Path("gau_tmp.txt").unlink(missing_ok=True)
    write_lines("gau_urls.txt", gau_urls)
    all_urls = sorted(set(read_lines("katana_urls.txt") + gau_urls))
    write_lines("allurls.txt", all_urls)
    log(f"    {count('katana_urls.txt')} crawled + {len(gau_urls)} archived = {len(all_urls)} unique URLs")

    # 4. JS files
    log("4/6 Extracting JS files")
    js = sorted({u for u in all_urls if JS_RE.search(u)})
    write_lines("js.txt", js)
    log(f"    {len(js)} JS files")

    # 5. nuclei
    log("5/6 Nuclei exposure scan on JS files")
    if js:
        # -silent: findings only (no banner / [INF] lines); -duc: skip update check
        with open("nuclei_errors.log", "w", encoding="utf-8") as errf:
            subprocess.call([tools["nuclei"], "-l", "js.txt", "-t", templates, "-c", str(a.c), "-silent", "-duc",
                             "-o", "nuclei_js_results.txt"], stderr=errf, stdin=subprocess.DEVNULL)
        log(f"    {count('nuclei_js_results.txt')} findings (saved to nuclei_js_results.txt)")
    else:
        log("    no JS files, skipping")

    # 6. sensitive files
    log("6/6 Searching for sensitive file extensions")
    sens = sorted({u for u in all_urls if SENSITIVE_RE.search(u)})
    write_lines("sensitive_files.txt", sens)
    log(f"    {len(sens)} potential sensitive files")

    log(f"Done. Results in: {outdir}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        err("Interrupted")
        sys.exit(130)
