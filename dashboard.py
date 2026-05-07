"""
dashboard.py — Streamlit UI.
Run: streamlit run dashboard.py
"""

import streamlit as st
import pandas as pd
import json
import tempfile
from analyzer import analyze

st.set_page_config(page_title="Log Analyzer", layout="wide")
st.title("🔍 Automated Log Analyzer")

uploaded = st.file_uploader("Upload log file (Apache / SSH / Firewall)", type=["log", "txt"])
ml_toggle = st.checkbox("Enable ML anomaly detection", value=True)

if uploaded:
    tmp = tempfile.mktemp(suffix=f"_{uploaded.name}")
    with open(tmp, "wb") as f:
        f.write(uploaded.read())

    with st.spinner("Analyzing..."):
        result = analyze(tmp, ml=ml_toggle)

    if "error" in result:
        st.error(result["error"])
    else:
        summary = result["summary"]
        flagged = result["flagged"]

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total Lines",    summary["total_lines"])
        c2.metric("Flagged Events", summary["flagged_events"])
        c3.metric("Unique IPs",     summary["unique_ips"])
        c4.metric("Flag Types",     len(summary["flags"]))

        if summary["flags"]:
            st.subheader("Flag Breakdown")
            st.bar_chart(pd.Series(summary["flags"]))

        if summary["top_offenders"]:
            st.subheader("Top Offending IPs")
            st.bar_chart(pd.Series(summary["top_offenders"]))

        if not flagged.empty:
            st.subheader("Flagged Events")
            cols = [c for c in ["ip", "flag", "count", "source", "raw"] if c in flagged.columns]
            st.dataframe(
                flagged[cols].drop_duplicates().sort_values("flag"),
                use_container_width=True,
                height=400,
            )
            csv = flagged.to_csv(index=False)
            st.download_button("⬇ Download flagged.csv", csv, "flagged.csv", "text/csv")
        else:
            st.success("No threats detected.")
else:
    st.info("Upload a log file to begin. Run `python demo.py` first to generate a sample.")
