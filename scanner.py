#!/usr/bin/env python3
"""
NetScan - Network Port Scanner
A fast, multi-threaded port scanner for authorized penetration testing.
Author: Akbar Qureshi
"""

import socket
import threading
import argparse
import sys
import json
import csv
from datetime import datetime
from queue import Queue

# ── Color codes for terminal output ──────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

# ── Common services mapped to port numbers ────────────────────────────────────
SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPC",
    135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle DB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "HTTP-Dev", 9200: "Elasticsearch", 27017: "MongoDB",
}

# ── Known vulnerable/interesting ports for pentesters ────────────────────────
INTERESTING_PORTS = {
    21: "FTP - Check for anonymous login",
    22: "SSH - Check for weak credentials / old version",
    23: "Telnet - INSECURE: plaintext protocol",
    25: "SMTP - Check for open relay",
    53: "DNS - Check for zone transfer",
    80: "HTTP - Check for web vulnerabilities",
    135: "MSRPC - Common attack vector on Windows",
    139: "NetBIOS - Legacy Windows file sharing",
    443: "HTTPS - Check SSL/TLS version",
    445: "SMB - Check for EternalBlue / MS17-010",
    1433: "MSSQL - Check for default credentials",
    3306: "MySQL - Check for remote root login",
    3389: "RDP - Check for BlueKeep / weak credentials",
    5900: "VNC - Often has weak/no authentication",
    6379: "Redis - Often exposed without authentication",
    27017: "MongoDB - Often exposed without authentication",
}

open_ports = []
lock = threading.Lock()


def banner():
    print(f"{CYAN}{BOLD}")
    print("  NetScan - Network Port Scanner v1.0")
    print("  by Akbar Qureshi")
    print(f"{RESET}{CYAN}  [!] For authorized testing only{RESET}\n")


def resolve_target(target):
    """Resolve hostname to IP address."""
    try:
        ip = socket.gethostbyname(target)
        hostname = socket.getfqdn(target)
        return ip, hostname
    except socket.gaierror:
        print(f"{RED}[ERROR] Cannot resolve host: {target}{RESET}")
        sys.exit(1)


def grab_banner(ip, port, timeout):
    """Attempt to grab service banner for extra info."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        # Send a basic probe for HTTP
        if port in (80, 8080, 8888):
            s.send(b"GET / HTTP/1.0\r\n\r\n")
        else:
            s.send(b"\r\n")
        banner_data = s.recv(1024).decode("utf-8", errors="ignore").strip()
        s.close()
        # Return first line only (clean output)
        return banner_data.split("\n")[0][:80] if banner_data else ""
    except Exception:
        return ""


def scan_port(ip, port, timeout, grab_banners):
    """Scan a single port and record result."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        s.close()

        if result == 0:
            service  = SERVICE_MAP.get(port, "Unknown")
            note     = INTERESTING_PORTS.get(port, "")
            banner_txt = grab_banner(ip, port, timeout) if grab_banners else ""

            with lock:
                open_ports.append({
                    "port":    port,
                    "service": service,
                    "banner":  banner_txt,
                    "note":    note,
                })
                # Print immediately as discovered
                flag = f" {YELLOW}★ {note}{RESET}" if note else ""
                b    = f" {CYAN}│ {banner_txt}{RESET}" if banner_txt else ""
                print(f"  {GREEN}[OPEN]{RESET}  Port {BOLD}{port:5d}{RESET}  {GREEN}{service:<16}{RESET}{b}{flag}")
    except Exception:
        pass


def worker(ip, timeout, grab_banners, queue):
    """Thread worker — pull ports from queue and scan."""
    while not queue.empty():
        port = queue.get()
        scan_port(ip, port, timeout, grab_banners)
        queue.task_done()


def build_port_list(port_arg):
    """Parse port argument into a list of integers."""
    ports = []
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def export_results(ip, hostname, ports, fmt, filename):
    """Export scan results to JSON or CSV."""
    if fmt == "json":
        data = {
            "scan_info": {
                "target_ip":   ip,
                "hostname":    hostname,
                "scan_time":   datetime.now().isoformat(),
                "total_open":  len(ports),
            },
            "open_ports": ports,
        }
        with open(filename, "w") as f:
            json.dump(data, f, indent=2)
    elif fmt == "csv":
        with open(filename, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["port", "service", "banner", "note"])
            writer.writeheader()
            writer.writerows(ports)
    print(f"\n{GREEN}[✓] Results saved to {filename}{RESET}")


def print_summary(ip, hostname, start_time, ports_scanned, threads):
    """Print a clean summary table at the end."""
    duration = (datetime.now() - start_time).total_seconds()
    print(f"\n{CYAN}{'─'*60}{RESET}")
    print(f"{BOLD}  Scan Summary{RESET}")
    print(f"{CYAN}{'─'*60}{RESET}")
    print(f"  Target       : {ip}  ({hostname})")
    print(f"  Ports scanned: {ports_scanned}")
    print(f"  Open ports   : {GREEN}{BOLD}{len(open_ports)}{RESET}")
    print(f"  Threads used : {threads}")
    print(f"  Duration     : {duration:.2f}s")
    print(f"{CYAN}{'─'*60}{RESET}")

    if open_ports:
        print(f"\n  {BOLD}Open Port Details:{RESET}")
        print(f"  {'Port':<8} {'Service':<16} {'Pentest Note'}")
        print(f"  {'─'*7} {'─'*15} {'─'*35}")
        for p in sorted(open_ports, key=lambda x: x["port"]):
            note = p["note"] if p["note"] else "—"
            print(f"  {p['port']:<8} {p['service']:<16} {YELLOW}{note}{RESET}")
    else:
        print(f"\n  {RED}No open ports found.{RESET}")
    print()


def main():
    banner()

    parser = argparse.ArgumentParser(
        description="NetScan — Fast Network Port Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py -t 192.168.1.1                     # Top 100 ports
  python scanner.py -t 192.168.1.1 -p 1-1000           # Port range
  python scanner.py -t 192.168.1.1 -p 22,80,443,3306   # Specific ports
  python scanner.py -t scanme.nmap.org --full           # All 65535 ports
  python scanner.py -t 192.168.1.1 -p 1-1000 --banner  # With banner grabbing (optional)
  python scanner.py -t 192.168.1.1 -o results.json     # Save JSON report
        """
    )
    parser.add_argument("-t", "--target",  required=True, help="Target IP or hostname")
    parser.add_argument("-p", "--ports",   default=None,  help="Ports: 80 | 1-1000 | 22,80,443")
    parser.add_argument("--full",          action="store_true", help="Scan all 65535 ports")
    parser.add_argument("--top100",        action="store_true", help="Scan top 100 common ports (default)")
    parser.add_argument("--threads",       type=int, default=100,  help="Thread count (default: 100)")
    parser.add_argument("--timeout",       type=float, default=1.0, help="Timeout per port in seconds (default: 1.0)")
    parser.add_argument("--banner",        action="store_true", help="Grab service banners")
    parser.add_argument("-o", "--output",  default=None, help="Output file (e.g. results.json or results.csv)")

    args = parser.parse_args()

    # ── Build port list ────────────────────────────────────────────────────
    TOP_100 = [
        21, 22, 23, 25, 53, 80, 88, 110, 111, 119, 135, 139, 143, 194,
        443, 445, 465, 514, 587, 631, 993, 995, 1080, 1194, 1433, 1521,
        1723, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2181, 2222, 2375,
        3306, 3389, 3690, 4444, 4848, 5432, 5555, 5800, 5900, 5984, 6379,
        6443, 7001, 7077, 7443, 7474, 8000, 8008, 8080, 8081, 8443, 8888,
        9000, 9001, 9042, 9090, 9200, 9300, 9418, 9999, 10000, 11211,
        27017, 27018, 28017, 50000, 50070, 61616
    ]

    if args.full:
        ports = list(range(1, 65536))
    elif args.ports:
        ports = build_port_list(args.ports)
    else:
        ports = TOP_100  # default

    # ── Resolve target ─────────────────────────────────────────────────────
    ip, hostname = resolve_target(args.target)
    start_time = datetime.now()

    print(f"  {BOLD}Target    :{RESET} {ip} ({hostname})")
    print(f"  {BOLD}Ports     :{RESET} {len(ports)} ports")
    print(f"  {BOLD}Threads   :{RESET} {args.threads}")
    print(f"  {BOLD}Timeout   :{RESET} {args.timeout}s per port")
    print(f"  {BOLD}Started   :{RESET} {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"\n{CYAN}  Scanning...{RESET}\n")

    # ── Queue + threads ────────────────────────────────────────────────────
    queue = Queue()
    for p in ports:
        queue.put(p)

    threads = []
    for _ in range(min(args.threads, len(ports))):
        t = threading.Thread(
            target=worker,
            args=(ip, args.timeout, args.banner, queue),
            daemon=True
        )
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    # ── Summary ────────────────────────────────────────────────────────────
    print_summary(ip, hostname, start_time, len(ports), args.threads)

    # ── Export ─────────────────────────────────────────────────────────────
    if args.output:
        fmt = "csv" if args.output.endswith(".csv") else "json"
        export_results(ip, hostname, open_ports, fmt, args.output)


if __name__ == "__main__":
    main()
