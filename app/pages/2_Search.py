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

st.set_page_config(page_title="NoteX — Search", layout="wide")
db.init_db()

st.title("Search Events")

c1, c2, c3, c4 = st.columns(4)
source = c1.selectbox("Source", options=["any", "ssh", "web"])
etype = c2.selectbox("Event Type", options=["any", "auth_fail", "auth_success", "http_request", "http_not_found", "http_denied"])
ip = c3.text_input("Source IP contains")
limit = c4.slider("Limit", 50, 2000, 500, step=50)

where = []
params = []
if source != "any":
    where.append("source=?")
    params.append(source)
if etype != "any":
    where.append("event_type=?")
    params.append(etype)
if ip.strip():
    where.append("src_ip LIKE ?")
    params.append(f"%{ip.strip()}%")

where_sql = " AND ".join(where)
rows = db.query_events(where_sql=where_sql, params=tuple(params), limit=limit)

df = pd.DataFrame(rows)
if df.empty:
    st.info("No results.")
else:
    if "extra_json" in df.columns:
        df["extra_json"] = df["extra_json"].apply(lambda x: x if not x else json.loads(x))
    st.dataframe(df, use_container_width=True, hide_index=True)
