# NetScan — Network Port Scanner

![Python](https://img.shields.io/badge/Python-3.7%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

A fast, multi-threaded network port scanner built in pure Python. Designed for authorized penetration testing and network reconnaissance. No third-party dependencies — runs on any system with Python 3.7+.

> ⚠️ **Ethical use only.** Only scan systems you own or have explicit written permission to test. Unauthorized scanning is illegal in most jurisdictions.

---

## Features

- **Multi-threaded** — scans hundreds of ports simultaneously (configurable thread count)
- **Service detection** — identifies 30+ common services (SSH, HTTP, MySQL, RDP, etc.)
- **Pentest notes** — flags high-risk ports with specific attack vectors to investigate
- **Banner grabbing** — optionally pulls service banners for version fingerprinting
- **Flexible targeting** — single port, range, comma-list, top 100, or full 65535
- **Export reports** — save results as JSON or CSV for documentation
- **Color-coded output** — clean terminal UI with instant open port highlighting
- **Zero dependencies** — only Python standard library (`socket`, `threading`, `argparse`)

---

## Demo

```
  NetScan - Network Port Scanner v1.0
  by Akbar Qureshi
  [!] For authorized testing only

  Target    : 45.33.32.156 (scanme.nmap.org)
  Ports     : 76 ports
  Threads   : 100
  Timeout   : 1.0s per port
  Started   : 2026-06-10 14:32:08

  Scanning...

  [OPEN]  Port    22  SSH              │ SSH-2.0-OpenSSH_6.6.1p1  ★ SSH - Check for weak credentials / old version
  [OPEN]  Port    80  HTTP             │ HTTP/1.1 200 OK           ★ HTTP - Check for web vulnerabilities
  [OPEN]  Port  9929  Unknown
  [OPEN]  Port 31337  Unknown

  ────────────────────────────────────────────────────────────
  Scan Summary
  ────────────────────────────────────────────────────────────
  Target       : 45.33.32.156  (scanme.nmap.org)
  Ports scanned: 76
  Open ports   : 4
  Threads used : 100
  Duration     : 3.42s
  ────────────────────────────────────────────────────────────

  Open Port Details:
  Port     Service          Pentest Note
  ─────── ─────────────── ─────────────────────────────────────
  22       SSH              SSH - Check for weak credentials / old version
  80       HTTP             HTTP - Check for web vulnerabilities
  9929     Unknown          —
  31337    Unknown          —
```

---

## Installation

```bash
# Clone the repo
git clone https://github.com/aq358237-alt/network-port-scanner.git
cd network-port-scanner

# No pip install needed — pure Python stdlib
python3 scanner.py --help
```

---

## Usage

```bash
# Scan top 100 common ports (default)
python3 scanner.py -t 192.168.1.1

# Scan a port range
python3 scanner.py -t 192.168.1.1 -p 1-1000

# Scan specific ports
python3 scanner.py -t 192.168.1.1 -p 22,80,443,3306,3389

# Full scan — all 65535 ports (use higher thread count for speed)
python3 scanner.py -t 192.168.1.1 --full --threads 500

# Enable banner grabbing
python3 scanner.py -t 192.168.1.1 -p 1-1000 --banner

# Save results to JSON
python3 scanner.py -t 192.168.1.1 -o results.json

# Save results to CSV
python3 scanner.py -t 192.168.1.1 -o results.csv

# Safe public demo target (authorised by nmap.org)
python3 scanner.py -t scanme.nmap.org
```

---

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-t`, `--target` | Target IP address or hostname | Required |
| `-p`, `--ports` | Ports to scan: `80`, `1-1000`, or `22,80,443` | Top 100 |
| `--full` | Scan all 65535 ports | Off |
| `--threads` | Number of concurrent threads | 100 |
| `--timeout` | Seconds to wait per port | 1.0 |
| `--banner` | Grab service banners | Off |
| `-o`, `--output` | Export to `.json` or `.csv` | Off |

---

## Sample JSON Output

See [`sample_output.json`](sample_output.json) for an example report.

---

## How It Works

```
Target IP
    │
    ▼
Port Queue (all target ports added)
    │
    ├──▶ Thread 1 ──▶ TCP connect() ──▶ Port open? ──▶ Banner grab (optional)
    ├──▶ Thread 2 ──▶ TCP connect() ──▶ Port open? ──▶ Service lookup
    ├──▶ Thread N ──▶ TCP connect() ──▶ Port closed / filtered
    │
    ▼
Results collector (thread-safe lock)
    │
    ▼
Summary table + JSON/CSV export
```

The scanner uses `socket.connect_ex()` — a non-blocking TCP connect that returns 0 on success (port open) or an error code (port closed/filtered). Multi-threading is handled with Python's `threading.Thread` and a `queue.Queue` so threads never duplicate work.

---

## Detected Services

| Port | Service | Pentest Note |
|------|---------|-------------|
| 21 | FTP | Check for anonymous login |
| 22 | SSH | Check for weak credentials / old version |
| 23 | Telnet | INSECURE: plaintext protocol |
| 80 / 8080 | HTTP | Check for web vulnerabilities |
| 443 | HTTPS | Check SSL/TLS version and cipher strength |
| 445 | SMB | Check for EternalBlue (MS17-010) |
| 3306 | MySQL | Check for remote root login |
| 3389 | RDP | Check for BlueKeep / weak credentials |
| 6379 | Redis | Often exposed without authentication |
| 27017 | MongoDB | Often exposed without authentication |

---

## Running Tests

```bash
python3 test_scanner.py
```

```
Running NetScan unit tests...

test_comma_separated ... ok
test_deduplication ... ok
test_mixed ... ok
test_range ... ok
test_single_port ... ok
test_common_ports_mapped ... ok
test_unknown_port_returns_default ... ok
test_high_risk_ports_noted ... ok
test_notes_are_strings ... ok

Ran 9 tests in 0.000s  OK
```

---

## Legal & Ethical Use

This tool is built for:
- Scanning your own systems and networks
- Authorized penetration testing engagements
- Learning and education in controlled environments (e.g. DVWA, HackTheBox, TryHackMe, your own lab VM)

**Do NOT use on systems without explicit written permission.**

---

## Author

**Akbar Qureshi**
CEH v13 | CompTIA Security+ | CompTIA Network+ | Cyber Security Expert (Simplilearn)

- LinkedIn: [linkedin.com/in/akbar-qureshi-secops](https://www.linkedin.com/in/akbar-qureshi-secops/)
- GitHub: [github.com/aq358237-alt](https://github.com/aq358237-alt)

---

## License

MIT License — see [LICENSE](LICENSE) for details.
