import tempfile
import sys
from pathlib import Path

import streamlit as st

# Ensure project root is importable when Streamlit runs pages.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from notex.ingest.file_import import sniff_and_parse
from notex.storage import db
from notex.detect.rules import run_all

st.set_page_config(page_title="NoteX — Ingest", layout="wide")
db.init_db()

st.title("Ingest Logs")

host = st.text_input("Host label (optional)", value="localhost")

cA, cB = st.columns([2, 1])
with cB:
    if st.button("Reset DB (clear events & alerts)", type="secondary"):
        db.reset_db()
        st.success("Database cleared.")

uploaded = st.file_uploader("Upload a log file (.log, .txt)", type=["log", "txt"])

def ingest_path(p: Path):
    rows = sniff_and_parse(p, host=host or "localhost")
    if not rows:
        st.warning("No parsable events found in this file.")
        return
    n = db.insert_events(rows)
    st.success(f"Inserted {n} events from {p.name}")

if uploaded is not None:
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(uploaded.getvalue())
        tmp_path = Path(tmp.name)
    ingest_path(tmp_path)

st.divider()
st.subheader("Run detections & correlation")
if st.button("Run rules now", type="primary"):
    res = run_all()
    st.success(f"Done. Alerts created: {res['alerts_created']}")
