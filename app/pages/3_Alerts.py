import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

# Ensure project root is importable when Streamlit runs pages.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from notex.storage import db

st.set_page_config(page_title="NoteX — Alerts", layout="wide")
db.init_db()

st.title("NoteX — Alerts")

alerts = db.query_alerts(limit=500)
df = pd.DataFrame(alerts)
if df.empty:
    st.info("No alerts yet. Upload logs and click 'Run rules now'.")
    st.stop()

st.dataframe(df[["ts_last", "severity", "rule_id", "entity", "count", "summary"]], use_container_width=True, hide_index=True)

st.subheader("Alert details")
alert_ids = df["id"].tolist()
sel = st.selectbox("Select alert", options=alert_ids)
row = df[df["id"] == sel].iloc[0].to_dict()

st.markdown(
    f"**Rule:** `{row['rule_id']}`  |  **Severity:** `{row['severity']}`  |  **Entity:** `{row.get('entity')}`  |  **Count:** `{row['count']}`  |  **Confidence:** `{row['confidence']}`"
)
st.write(row["summary"])

details = row.get("details_json")
if details:
    try:
        st.json(json.loads(details))
    except Exception:
        st.code(details)
