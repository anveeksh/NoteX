import sys
from pathlib import Path

import streamlit as st
import yaml

# Ensure project root is importable when Streamlit runs pages.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from notex.detect.rules import RULES_DIR

st.set_page_config(page_title="NoteX — Rules", layout="wide")

st.title("Detection Rules (YAML)")

rule_files = sorted([p.name for p in RULES_DIR.glob("*.yml")])
if not rule_files:
    st.error("No rule files found.")
    st.stop()

fname = st.selectbox("Select rule file", options=rule_files)
path = RULES_DIR / fname

content = path.read_text(encoding="utf-8")
edited = st.text_area("YAML", value=content, height=420)

c1, c2 = st.columns([1, 4])
with c1:
    if st.button("Save"):
        try:
            yaml.safe_load(edited)
        except Exception as e:
            st.error(f"Invalid YAML: {e}")
            st.stop()
        path.write_text(edited, encoding="utf-8")
        st.success("Saved.")
with c2:
    st.caption("Edit the YAML and save. Invalid YAML will break rule loading.")
