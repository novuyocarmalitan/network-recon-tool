#!/usr/bin/env python3
"""
net_recon.py — Network Reconnaissance Script
For use in authorised lab environments only.
"""

import argparse
import socket
import json
import sys
import threading
import time
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


# ─── Colour helpers ──────────────────────────────────────────────────────────

class C:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

def ok(msg):  print(f"  {C.GREEN}✔{C.RESET}  {msg}")
def err(msg): print(f"  {C.RED}✘{C.RESET}  {msg}")
def info(msg):print(f"  {C.CYAN}→{C.RESET}  {msg}")
def warn(msg):print(f"  {C.YELLOW}!{C.RESET}  {msg}")


# ─── Common ports ─────────────────────────────────────────────────────────────

COMMON_PORTS = {
    21:   "FTP",       22:  "SSH",        23:  "Telnet",
    25:   "SMTP",      53:  "DNS",        80:  "HTTP",
    110:  "POP3",      143: "IMAP",       443: "HTTPS",
    445:  "SMB",       3306:"MySQL",      3389:"RDP",
    5432: "PostgreSQL",5900:"VNC",        6379:"Redis",
    8080: "HTTP-Alt",  8443:"HTTPS-Alt",  27017:"MongoDB",
}

TOP_1000 = list(range(1, 1001))


# ─── DNS resolution ───────────────────────────────────────────────────────────

def resolve(target: str) -> dict:
    result = {"target": target, "ip": None, "hostname": None, "error": None}
    try:
        ip = socket.gethostbyname(target)
        result["ip"] = ip
        try:
            result["hostname"] = socket.gethostbyaddr(ip)[0]
        except socket.herror:
            result["hostname"] = target
    except socket.gaierror as e:
        result["error"] = str(e)
    return result


# ─── Port scan ────────────────────────────────────────────────────────────────

def scan_port(ip: str, port: int, timeout: float) -> dict | None:
    """Return port info dict if open, else None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                return {
                    "port":    port,
                    "state":   "open",
                    "service": COMMON_PORTS.get(port, "unknown"),
                    "banner":  None,
                }
    except (socket.error, OSError):
        pass
    return None


def scan_ports(ip: str, ports: list[int], timeout: float,
               threads: int, verbose: bool) -> list[dict]:
    open_ports = []
    lock = threading.Lock()
    done = 0
    total = len(ports)

    def worker(port):
        nonlocal done
        result = scan_port(ip, port, timeout)
        with lock:
            done += 1
            if verbose and done % 100 == 0:
                pct = done / total * 100
                print(f"\r  {C.DIM}Scanning… {done}/{total} ({pct:.0f}%){C.RESET}", end="", flush=True)
            if result:
                open_ports.append(result)

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(worker, p): p for p in ports}
        for f in as_completed(futures):
            try:
                f.result()
            except Exception:
                pass

    if verbose:
        print()  # newline after progress
    return sorted(open_ports, key=lambda x: x["port"])


# ─── Banner grabbing ──────────────────────────────────────────────────────────

HTTP_PROBES = {80, 443, 8080, 8443}

def grab_banner(ip: str, port: int, timeout: float = 3.0) -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            if port in HTTP_PROBES:
                probe = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode()
            else:
                probe = b""
            if probe:
                s.sendall(probe)
            time.sleep(0.3)
            raw = s.recv(1024)
            banner = raw.decode("utf-8", errors="replace").strip()
            # Keep only first 2 lines
            lines = [l.strip() for l in banner.splitlines() if l.strip()]
            return " | ".join(lines[:2])[:200] if lines else None
    except Exception:
        return None


def enrich_banners(ip: str, ports: list[dict], timeout: float,
                   threads: int) -> list[dict]:
    def worker(entry):
        entry["banner"] = grab_banner(ip, entry["port"], timeout)
        return entry

    with ThreadPoolExecutor(max_workers=threads) as ex:
        results = list(ex.map(worker, ports))
    return results


# ─── OS fingerprint (TTL heuristic) ──────────────────────────────────────────

def ttl_os_guess(ip: str) -> str | None:
    """Very rough OS guess via ping TTL (requires ping on PATH)."""
    import subprocess, re
    try:
        out = subprocess.check_output(
            ["ping", "-c", "1", "-W", "1", ip],
            stderr=subprocess.DEVNULL, timeout=3
        ).decode()
        m = re.search(r"ttl=(\d+)", out, re.IGNORECASE)
        if m:
            ttl = int(m.group(1))
            if ttl <= 64:  return f"Linux/Unix (TTL {ttl})"
            if ttl <= 128: return f"Windows (TTL {ttl})"
            return f"Unknown (TTL {ttl})"
    except Exception:
        pass
    return None


# ─── HTML report ──────────────────────────────────────────────────────────────

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Recon Report — {target}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Exo+2:wght@300;600;800&display=swap');

  :root {{
    --bg:       #0a0c10;
    --surface:  #111520;
    --border:   #1e2a3a;
    --accent:   #00e5ff;
    --accent2:  #ff6b35;
    --green:    #39ff14;
    --text:     #c8d8e8;
    --dim:      #4a6070;
    --red:      #ff4466;
  }}

  * {{ box-sizing: border-box; margin: 0; padding: 0; }}

  body {{
    background: var(--bg);
    color: var(--text);
    font-family: 'Share Tech Mono', monospace;
    padding: 2rem;
    min-height: 100vh;
  }}

  /* scanline overlay */
  body::before {{
    content: "";
    position: fixed; inset: 0;
    background: repeating-linear-gradient(
      0deg, transparent, transparent 2px,
      rgba(0,229,255,.015) 2px, rgba(0,229,255,.015) 4px
    );
    pointer-events: none;
    z-index: 999;
  }}

  header {{
    border-left: 4px solid var(--accent);
    padding-left: 1.5rem;
    margin-bottom: 2.5rem;
  }}

  header h1 {{
    font-family: 'Exo 2', sans-serif;
    font-weight: 800;
    font-size: 2rem;
    color: var(--accent);
    text-transform: uppercase;
    letter-spacing: .15em;
  }}

  header .meta {{
    font-size: .75rem;
    color: var(--dim);
    margin-top: .4rem;
    line-height: 1.8;
  }}

  .grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 1rem;
    margin-bottom: 2.5rem;
  }}

  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-top: 2px solid var(--accent);
    padding: 1.2rem 1.4rem;
    border-radius: 2px;
  }}

  .card .label {{
    font-size: .65rem;
    text-transform: uppercase;
    letter-spacing: .12em;
    color: var(--dim);
    margin-bottom: .4rem;
  }}

  .card .value {{
    font-size: 1.25rem;
    font-family: 'Exo 2', sans-serif;
    font-weight: 600;
    color: var(--accent);
  }}

  .card.warn .value {{ color: var(--accent2); }}
  .card.danger .value {{ color: var(--red); }}

  h2 {{
    font-family: 'Exo 2', sans-serif;
    font-weight: 600;
    font-size: 1rem;
    text-transform: uppercase;
    letter-spacing: .1em;
    color: var(--accent);
    border-bottom: 1px solid var(--border);
    padding-bottom: .5rem;
    margin-bottom: 1rem;
  }}

  section {{ margin-bottom: 2.5rem; }}

  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: .82rem;
  }}

  thead tr {{
    background: var(--surface);
    color: var(--dim);
    font-size: .65rem;
    text-transform: uppercase;
    letter-spacing: .1em;
  }}

  thead th {{ padding: .55rem .9rem; text-align: left; font-weight: normal; }}

  tbody tr {{
    border-bottom: 1px solid var(--border);
    transition: background .15s;
  }}

  tbody tr:hover {{ background: rgba(0,229,255,.04); }}

  tbody td {{ padding: .55rem .9rem; vertical-align: top; }}

  .port-num {{ color: var(--accent); font-weight: bold; }}

  .state-open {{
    color: var(--green);
    font-size: .7rem;
    background: rgba(57,255,20,.08);
    border: 1px solid rgba(57,255,20,.2);
    padding: .15rem .5rem;
    border-radius: 2px;
  }}

  .service {{ color: var(--accent2); }}

  .banner {{
    color: var(--dim);
    font-size: .75rem;
    word-break: break-all;
  }}

  .risk-high   {{ color: var(--red); }}
  .risk-medium {{ color: var(--accent2); }}
  .risk-low    {{ color: var(--green); }}

  .tag {{
    display: inline-block;
    font-size: .65rem;
    padding: .15rem .45rem;
    border-radius: 2px;
    margin: .1rem;
    background: rgba(0,229,255,.07);
    border: 1px solid rgba(0,229,255,.15);
    color: var(--accent);
  }}

  footer {{
    margin-top: 3rem;
    padding-top: 1rem;
    border-top: 1px solid var(--border);
    font-size: .68rem;
    color: var(--dim);
    text-align: center;
  }}
</style>
</head>
<body>

<header>
  <h1>&#x25A3; Recon Report</h1>
  <div class="meta">
    Target: <strong style="color:var(--text)">{target}</strong> &nbsp;|&nbsp;
    IP: <strong style="color:var(--text)">{ip}</strong> &nbsp;|&nbsp;
    Hostname: <strong style="color:var(--text)">{hostname}</strong><br>
    OS Guess: <strong style="color:var(--text)">{os_guess}</strong> &nbsp;|&nbsp;
    Scan Duration: <strong style="color:var(--text)">{duration}s</strong> &nbsp;|&nbsp;
    Generated: <strong style="color:var(--text)">{timestamp}</strong>
  </div>
</header>

<div class="grid">
  <div class="card">
    <div class="label">Open Ports</div>
    <div class="value">{open_count}</div>
  </div>
  <div class="card warn">
    <div class="label">Banners Grabbed</div>
    <div class="value">{banner_count}</div>
  </div>
  <div class="card danger">
    <div class="label">High-Risk Services</div>
    <div class="value">{high_risk}</div>
  </div>
  <div class="card">
    <div class="label">Ports Scanned</div>
    <div class="value">{ports_scanned}</div>
  </div>
</div>

<section>
  <h2>Open Ports &amp; Banners</h2>
  <table>
    <thead>
      <tr>
        <th>Port</th>
        <th>State</th>
        <th>Service</th>
        <th>Risk</th>
        <th>Banner / Response</th>
      </tr>
    </thead>
    <tbody>
      {port_rows}
    </tbody>
  </table>
</section>

<section>
  <h2>Detected Services</h2>
  <div style="padding:.5rem 0">
    {service_tags}
  </div>
</section>

<section>
  <h2>Raw JSON Data</h2>
  <pre style="background:var(--surface);border:1px solid var(--border);padding:1.2rem;
              border-radius:2px;font-size:.72rem;overflow-x:auto;color:var(--dim)">{raw_json}</pre>
</section>

<footer>
  net_recon.py &mdash; For authorised lab use only &mdash; Not for use on systems without explicit permission
</footer>

</body>
</html>"""

HIGH_RISK_PORTS = {21, 23, 445, 3389, 5900, 27017, 6379}

RISK_MAP = {
    21: "high", 22: "medium", 23: "high", 25: "medium",
    53: "low",  80: "low",    110:"medium", 143:"medium",
    443:"low",  445:"high",   3306:"medium", 3389:"high",
    5432:"medium", 5900:"high", 6379:"high", 8080:"low",
    8443:"low", 27017:"high",
}

def risk_label(port):
    r = RISK_MAP.get(port, "low")
    return f'<span class="risk-{r}">{r.upper()}</span>'

def build_report(data: dict, output_path: Path):
    ports = data.get("open_ports", [])
    rows = []
    for p in ports:
        banner = p.get("banner") or "<span style='color:#2a3a4a'>—</span>"
        rows.append(
            f"<tr>"
            f"<td class='port-num'>{p['port']}</td>"
            f"<td><span class='state-open'>OPEN</span></td>"
            f"<td class='service'>{p['service']}</td>"
            f"<td>{risk_label(p['port'])}</td>"
            f"<td class='banner'>{banner}</td>"
            f"</tr>"
        )

    services = sorted({p["service"] for p in ports if p["service"] != "unknown"})
    tags = " ".join(f"<span class='tag'>{s}</span>" for s in services)

    html = HTML_TEMPLATE.format(
        target      = data["target"],
        ip          = data.get("ip", "N/A"),
        hostname    = data.get("hostname", "N/A"),
        os_guess    = data.get("os_guess") or "Unknown",
        duration    = data.get("duration", "?"),
        timestamp   = data.get("timestamp", ""),
        open_count  = len(ports),
        banner_count= sum(1 for p in ports if p.get("banner")),
        high_risk   = sum(1 for p in ports if p["port"] in HIGH_RISK_PORTS),
        ports_scanned = data.get("ports_scanned", 0),
        port_rows   = "\n      ".join(rows) if rows else "<tr><td colspan='5' style='color:var(--dim);text-align:center'>No open ports found</td></tr>",
        service_tags= tags or "<span style='color:var(--dim)'>None detected</span>",
        raw_json    = json.dumps(data, indent=2),
    )
    output_path.write_text(html, encoding="utf-8")


# ─── CLI ──────────────────────────────────────────────────────────────────────

def parse_ports(spec: str) -> list[int]:
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def main():
    parser = argparse.ArgumentParser(
        description="net_recon.py — port scanner, banner grabber, report generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python net_recon.py 192.168.1.1
  python net_recon.py 192.168.1.1 --ports 22,80,443,3306
  python net_recon.py 192.168.1.1 --ports 1-1024 --threads 200 --timeout 0.5
  python net_recon.py scanme.nmap.org --top1000 --output report.html

⚠  Only use on systems you own or have explicit written permission to scan.
""")
    parser.add_argument("target", help="IP address or hostname")
    parser.add_argument("--ports",    default="common",
                        help="Comma-separated ports/ranges (e.g. 22,80,443 or 1-1024). Default: common")
    parser.add_argument("--top1000",  action="store_true",
                        help="Scan top 1000 ports (overrides --ports)")
    parser.add_argument("--timeout",  type=float, default=1.0,
                        help="Per-port connect timeout in seconds (default: 1.0)")
    parser.add_argument("--threads",  type=int,   default=150,
                        help="Concurrent scan threads (default: 150)")
    parser.add_argument("--no-banners", action="store_true",
                        help="Skip banner grabbing")
    parser.add_argument("--output",   default="recon_report.html",
                        help="HTML report output path (default: recon_report.html)")
    parser.add_argument("--json",     default="recon_report.json",
                        help="JSON output path (default: recon_report.json)")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    print(f"\n{C.BOLD}{C.CYAN}  ██ NET_RECON.PY ██{C.RESET}\n")
    print(f"  {C.DIM}For authorised lab use only{C.RESET}\n")
    print(f"  {'─'*50}")

    # Resolve target
    info(f"Resolving {args.target} …")
    dns = resolve(args.target)
    if dns["error"]:
        err(f"Resolution failed: {dns['error']}")
        sys.exit(1)
    ok(f"IP: {dns['ip']}  Hostname: {dns['hostname']}")

    # Choose port list
    if args.top1000:
        ports = TOP_1000
        label = "top-1000"
    elif args.ports == "common":
        ports = sorted(COMMON_PORTS.keys())
        label = f"{len(ports)} common"
    else:
        ports = parse_ports(args.ports)
        label = f"{len(ports)} specified"
    info(f"Scanning {label} ports with {args.threads} threads (timeout {args.timeout}s) …")

    t0 = time.time()
    open_ports = scan_ports(dns["ip"], ports, args.timeout, args.threads, args.verbose)
    scan_time = round(time.time() - t0, 2)

    if open_ports:
        ok(f"Found {len(open_ports)} open port(s) in {scan_time}s")
        for p in open_ports:
            svc = f"[{p['service']}]" if p["service"] != "unknown" else ""
            risk = "⚠ HIGH" if p["port"] in HIGH_RISK_PORTS else ""
            print(f"       {C.GREEN}{p['port']:>5}{C.RESET}  {C.CYAN}{svc:<18}{C.RESET}  {C.RED}{risk}{C.RESET}")
    else:
        warn(f"No open ports found in {scan_time}s")

    # Banner grabbing
    if not args.no_banners and open_ports:
        info(f"Grabbing banners from {len(open_ports)} open port(s) …")
        open_ports = enrich_banners(dns["ip"], open_ports, timeout=3.0, threads=30)
        grabbed = sum(1 for p in open_ports if p.get("banner"))
        ok(f"Banners captured: {grabbed}/{len(open_ports)}")

    # OS guess
    info("Estimating OS via TTL …")
    os_guess = ttl_os_guess(dns["ip"])
    if os_guess:
        ok(f"OS guess: {os_guess}")
    else:
        warn("Could not determine OS (ping unavailable or blocked)")

    # Build result
    result = {
        "target":        args.target,
        "ip":            dns["ip"],
        "hostname":      dns["hostname"],
        "os_guess":      os_guess,
        "timestamp":     datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "duration":      scan_time,
        "ports_scanned": len(ports),
        "open_ports":    open_ports,
    }

    # Write JSON
    json_path = Path(args.json)
    json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    ok(f"JSON saved → {json_path}")

    # Write HTML report
    html_path = Path(args.output)
    build_report(result, html_path)
    ok(f"HTML report saved → {html_path}")

    print(f"\n  {'─'*50}")
    print(f"  {C.BOLD}Done.{C.RESET}  {len(open_ports)} open port(s) on {dns['ip']}\n")


if __name__ == "__main__":
    main()
