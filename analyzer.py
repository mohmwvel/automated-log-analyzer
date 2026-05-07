"""
analyzer.py — Parse Apache/SSH/firewall logs, detect threats.

Supported log formats:
  Apache:   127.0.0.1 - - [10/Oct/2024:13:55:36 -0700] "GET /admin HTTP/1.1" 401 512
  SSH:      May  7 10:23:01 host sshd[1234]: Failed password for root from 192.168.1.1 port 22 ssh2
  Firewall: 2024-10-10 13:55:36 BLOCK TCP 192.168.1.1:4321 -> 10.0.0.1:22
"""

import re
import pandas as pd
from pathlib import Path
from typing import Optional

PATTERNS = {
    "apache": re.compile(
        r'(?P<ip>\d+\.\d+\.\d+\.\d+).*?\[(?P<time>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})'
    ),
    "ssh": re.compile(
        r'(?P<time>\w+\s+\d+\s+[\d:]+).*?(?P<event>Failed|Accepted|Invalid)\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)'
    ),
    "firewall": re.compile(
        r'(?P<time>[\d\-]+ [\d:]+)\s+(?P<action>BLOCK|ALLOW)\s+\w+\s+(?P<src_ip>\d+\.\d+\.\d+\.\d+):\d+\s+->\s+(?P<dst_ip>\d+\.\d+\.\d+\.\d+):(?P<dst_port>\d+)'
    ),
}

BRUTE_THRESHOLD = 10
SCAN_THRESHOLD  = 5


def _has_cols(df, *cols):
    return all(c in df.columns for c in cols)


def detect_format(line):
    for fmt, pat in PATTERNS.items():
        if pat.search(line):
            return fmt
    return None


def parse_file(path):
    try:
        lines = Path(path).read_text(errors="ignore").splitlines()
    except FileNotFoundError:
        return pd.DataFrame()

    records = []
    for line in lines:
        fmt = detect_format(line)
        if not fmt:
            continue
        m = PATTERNS[fmt].search(line)
        if not m:
            continue
        rec = {"source": fmt, "raw": line, **m.groupdict()}
        if "src_ip" in rec:
            rec["ip"] = rec.pop("src_ip")
        records.append(rec)

    return pd.DataFrame(records) if records else pd.DataFrame()


def detect_brute_force(df):
    if df.empty or not _has_cols(df, "source", "ip"):
        return pd.DataFrame()
    parts = []
    if "event" in df.columns:
        parts.append(df[(df["source"] == "ssh") & (df["event"] == "Failed")])
    if "status" in df.columns:
        parts.append(df[(df["source"] == "apache") & (df["status"] == "401")])
    if not parts:
        return pd.DataFrame()
    combined = pd.concat(parts)
    if combined.empty:
        return pd.DataFrame()
    counts = combined.groupby("ip").size()
    ips = counts[counts >= BRUTE_THRESHOLD].index
    result = combined[combined["ip"].isin(ips)].copy()
    result["flag"]  = "BRUTE_FORCE"
    result["count"] = result["ip"].map(counts)
    return result


def detect_suspicious_ips(df):
    if df.empty or not _has_cols(df, "source", "ip", "action"):
        return pd.DataFrame()
    blocked = df[(df["source"] == "firewall") & (df["action"] == "BLOCK")]
    if blocked.empty:
        return pd.DataFrame()
    counts = blocked.groupby("ip").size()
    ips    = counts[counts >= 3].index
    result = blocked[blocked["ip"].isin(ips)].copy()
    result["flag"]  = "SUSPICIOUS_IP"
    result["count"] = result["ip"].map(counts)
    return result


def detect_port_scan(df):
    if df.empty or not _has_cols(df, "source", "ip", "dst_port"):
        return pd.DataFrame()
    fw = df[df["source"] == "firewall"].copy()
    if fw.empty:
        return pd.DataFrame()
    variety = fw.groupby("ip")["dst_port"].nunique()
    ips     = variety[variety >= SCAN_THRESHOLD].index
    result  = fw[fw["ip"].isin(ips)].copy()
    result["flag"]  = "PORT_SCAN"
    result["count"] = result["ip"].map(variety)
    return result


def detect_repeated_failures(df):
    if df.empty or not _has_cols(df, "source", "ip", "status"):
        return pd.DataFrame()
    apache = df[df["source"] == "apache"].copy()
    if apache.empty:
        return pd.DataFrame()
    errors = apache[apache["status"].str.startswith(("4", "5"), na=False)]
    counts = errors.groupby("ip").size()
    ips    = counts[counts >= BRUTE_THRESHOLD].index
    result = errors[errors["ip"].isin(ips)].copy()
    result["flag"]  = "REPEATED_ERRORS"
    result["count"] = result["ip"].map(counts)
    return result


def analyze(path, ml=True):
    df = parse_file(path)
    if df.empty:
        return {"error": "No parseable log entries found.", "df": df,
                "flagged": pd.DataFrame(), "summary": {}}

    parts = [fn(df) for fn in [detect_brute_force, detect_suspicious_ips,
                                detect_port_scan, detect_repeated_failures]]

    if ml:
        try:
            from ml_model import detect_anomalies
            a = detect_anomalies(df)
            if not a.empty:
                parts.append(a)
        except Exception:
            pass

    valid   = [f for f in parts if not f.empty]
    flagged = pd.concat(valid, ignore_index=True) if valid else pd.DataFrame()

    summary = {
        "total_lines":    len(df),
        "flagged_events": len(flagged),
        "unique_ips":     int(df["ip"].nunique()) if "ip" in df.columns else 0,
        "flags":          flagged["flag"].value_counts().to_dict() if not flagged.empty else {},
        "top_offenders":  (
            flagged.groupby("ip")["flag"].count()
                   .sort_values(ascending=False).head(10).to_dict()
            if not flagged.empty else {}
        ),
    }
    return {"df": df, "flagged": flagged, "summary": summary}


if __name__ == "__main__":
    import sys, json
    path   = sys.argv[1] if len(sys.argv) > 1 else "sample.log"
    result = analyze(path)
    print(json.dumps(result.get("summary", {}), indent=2))
    flagged = result.get("flagged", pd.DataFrame())
    if not flagged.empty:
        cols = [c for c in ["ip", "flag", "count", "raw"] if c in flagged.columns]
        print(flagged[cols].drop_duplicates().to_string(index=False))
