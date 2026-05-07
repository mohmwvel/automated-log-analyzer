"""
demo.py — Generate sample.log and run analyzer. No real log file needed.

Sample log format produced:
  Apache:   1.2.3.4 - - [07/May/2026:10:00:01 -0000] "GET /admin HTTP/1.1" 401 512
  SSH:      May  7 10:00:01 host sshd[100]: Failed password for root from 5.6.7.8 port 22 ssh2
  Firewall: 2026-05-07 10:00:01 BLOCK TCP 9.10.11.12:5555 -> 10.0.0.1:22

Expected output (example):
  {
    "total_lines": 320,
    "flagged_events": 87,
    "unique_ips": 12,
    "flags": {"BRUTE_FORCE": 30, "ML_ANOMALY": 40, ...},
    "top_offenders": {"5.6.7.8": 30, ...}
  }
"""

import random
import json
from pathlib import Path
import tempfile
from analyzer import analyze

GOOD_IPS    = [f"10.0.0.{i}" for i in range(1, 8)]
ATTACK_IPS  = ["5.6.7.8", "1.2.3.4", "99.88.77.66"]
SCAN_IP     = "200.200.200.200"
PATHS       = ["/", "/index.html", "/about", "/login", "/admin", "/wp-admin", "/.env"]
USERS       = ["root", "admin", "ubuntu", "user"]

def apache(ip, status, path="/"):
    return f'{ip} - - [07/May/2026:10:00:01 -0000] "GET {path} HTTP/1.1" {status} 512'

def ssh_fail(ip, user="root"):
    return f'May  7 10:00:01 host sshd[100]: Failed password for {user} from {ip} port 22 ssh2'

def ssh_ok(ip, user="deploy"):
    return f'May  7 10:00:01 host sshd[100]: Accepted password for {user} from {ip} port 22 ssh2'

def firewall(src, dst_port, action="BLOCK"):
    return f'2026-05-07 10:00:01 {action} TCP {src}:55000 -> 10.0.0.1:{dst_port}'


def generate_sample_log(path=None, n=300):
    if path is None:
        import tempfile
        path = tempfile.mktemp(suffix='.log')
    lines = []

    # Normal traffic
    for _ in range(n // 2):
        ip  = random.choice(GOOD_IPS)
        lines.append(apache(ip, 200, random.choice(PATHS[:4])))

    # Brute force SSH (attack IP hammers failed logins)
    for ip in ATTACK_IPS:
        for _ in range(30):
            lines.append(ssh_fail(ip, random.choice(USERS)))

    # Apache 401 storm
    for _ in range(20):
        lines.append(apache("1.2.3.4", 401, "/admin"))

    # Port scan
    for port in range(20, 30):
        lines.append(firewall(SCAN_IP, port))

    # Firewall blocks on attack IPs
    for ip in ATTACK_IPS:
        for _ in range(5):
            lines.append(firewall(ip, 22))

    # Legit firewall allows
    for ip in GOOD_IPS:
        lines.append(firewall(ip, 443, "ALLOW"))

    random.shuffle(lines)
    Path(path).write_text("\n".join(lines))
    print(f"[demo] Wrote {len(lines)} lines to {path}")
    return path


if __name__ == "__main__":
    log_path = generate_sample_log()
    result   = analyze(log_path, ml=True)

    print("\n── Summary ─────────────────────────────")
    print(json.dumps(result["summary"], indent=2))

    flagged = result.get("flagged", None)
    if flagged is not None and not flagged.empty:
        cols = [c for c in ["ip", "flag", "count", "raw"] if c in flagged.columns]
        deduped = flagged[cols].drop_duplicates(subset=["ip", "flag"]).sort_values("flag")
        print("\n── Flagged Events (deduplicated) ────────")
        print(deduped.to_string(index=False, max_colwidth=80))
    else:
        print("\n[demo] No flagged events detected.")
