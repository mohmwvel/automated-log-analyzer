"""
ml_model.py — Isolation Forest on per-IP feature vectors.
Features: request_count, error_rate, unique_paths, unique_ports
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for ip, grp in df.groupby("ip"):
        feat = {"ip": ip, "total": len(grp)}
        if "status" in grp.columns:
            feat["error_rate"] = grp["status"].str.startswith(("4", "5"), na=False).mean()
        else:
            feat["error_rate"] = 0.0
        feat["unique_paths"] = grp["path"].nunique() if "path" in grp.columns else 0
        feat["unique_ports"] = grp["dst_port"].nunique() if "dst_port" in grp.columns else 0
        rows.append(feat)
    return pd.DataFrame(rows).fillna(0)


def detect_anomalies(df: pd.DataFrame, contamination: float = 0.05) -> pd.DataFrame:
    if "ip" not in df.columns or df["ip"].nunique() < 5:
        return pd.DataFrame()

    feat_df = build_features(df)
    X = feat_df.drop(columns=["ip"]).values

    model = IsolationForest(contamination=contamination, random_state=42, n_estimators=100)
    feat_df["anomaly_score"] = model.fit_predict(X)

    outliers = feat_df[feat_df["anomaly_score"] == -1].copy()
    if outliers.empty:
        return pd.DataFrame()

    # merge back to original rows
    anomalous_ips = set(outliers["ip"])
    result = df[df["ip"].isin(anomalous_ips)].copy()
    result["flag"]  = "ML_ANOMALY"
    result["count"] = result["ip"].map(feat_df.set_index("ip")["total"])
    return result
