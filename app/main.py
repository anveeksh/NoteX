"""Streamlit entrypoint for NoteX.

When Streamlit runs a multi-page app, the current working directory can
vary depending on how it is launched (local, Streamlit Cloud, etc.).
If the project root isn't on PYTHONPATH, `import notex` will fail.

This tiny bootstrap ensures the project root is always importable.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]  # app/.. -> project root
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st

from notex.storage import db

st.set_page_config(
    page_title="NoteX — Log Analyzer & Threat Correlation",
    layout="wide",
)

db.init_db()

st.title("NoteX — Log Analyzer & Threat Correlation Engine")

c1, c2, c3 = st.columns(3)
c1.metric("Events", db.count_events())
c2.metric("Alerts", db.count_alerts())
c3.metric("Newest Event", db.newest_event_ts() or "—")

st.info("Use the pages in the sidebar: Ingest, Search, Alerts, Rules.")
