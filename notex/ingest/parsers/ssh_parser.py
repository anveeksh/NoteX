from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, List

RE_FAIL = re.compile(r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+Failed password for (invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)")
RE_OK   = re.compile(r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+Accepted password for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)")

MON = {"Jan":1,"Feb":2,"Mar":3,"Apr":4,"May":5,"Jun":6,"Jul":7,"Aug":8,"Sep":9,"Oct":10,"Nov":11,"Dec":12}

def _syslog_ts(mon: str, day: str, hhmmss: str) -> datetime:
    year = datetime.now(timezone.utc).year
    return datetime(year, MON.get(mon, 1), int(day), int(hhmmss[0:2]), int(hhmmss[3:5]), int(hhmmss[6:8]), tzinfo=timezone.utc)

def _eid(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:32]

def parse_ssh_auth_log(text: str, host: str = "localhost") -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue

        m = RE_FAIL.match(line)
        if m:
            ts = _syslog_ts(m.group("mon"), m.group("day"), m.group("time"))
            events.append({
                "id": _eid(line),
                "ts": ts.isoformat(),
                "host": host,
                "source": "ssh",
                "event_type": "auth_fail",
                "src_ip": m.group("ip"),
                "user": m.group("user"),
                "action": "ssh_login",
                "path": None,
                "status": None,
                "raw": line,
                "extra_json": None,
            })
            continue

        m = RE_OK.match(line)
        if m:
            ts = _syslog_ts(m.group("mon"), m.group("day"), m.group("time"))
            events.append({
                "id": _eid(line),
                "ts": ts.isoformat(),
                "host": host,
                "source": "ssh",
                "event_type": "auth_success",
                "src_ip": m.group("ip"),
                "user": m.group("user"),
                "action": "ssh_login",
                "path": None,
                "status": None,
                "raw": line,
                "extra_json": None,
            })
    return events
