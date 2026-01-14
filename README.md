# NoteX — Log Analyzer & Threat Correlation (Mini-SIEM)

A small cross-platform (macOS/Linux/Windows) mini-SIEM built with **Python + Streamlit + SQLite**.

## Features
- Upload logs (SSH auth + Nginx access)
- Store normalized events in SQLite
- Run YAML detection rules
- Correlation rule: SSH brute-force ➜ successful login
- Search events and view alerts
- Reset DB button (for clean demos)

## Quick Start

### 1) Install dependencies
```bash
python -m venv .venv
source .venv/bin/activate   # macOS/Linux
# .venv\Scripts\activate  # Windows PowerShell
pip install -r requirements.txt
```

### 2) Run the app
```bash
streamlit run app/main.py
```

### 3) Demo with sample logs
Upload:
- `samples/ssh_auth_sample.log`
- `samples/nginx_access_sample.log`

Then click **Run rules now** and view results in **Alerts**.

Generated: 2026-01-14T20:06:33.757172+00:00
