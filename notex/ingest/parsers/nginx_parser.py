from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List

NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)"\s*$'
)

def _eid(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:32]

def parse_nginx_ts(ts: str) -> datetime:
    # 14/Jan/2026:10:05:01 +0000
    return datetime.strptime(ts.strip(), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)

def parse_nginx_access_log(text: str, host: str = "localhost") -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = NGINX_RE.match(line)
        if not m:
            continue

        ts = parse_nginx_ts(m.group("ts"))
        status = int(m.group("status"))
        path = m.group("path")
        ip = m.group("ip")

        if status in (401, 403):
            event_type = "http_denied"
        elif status == 404:
            event_type = "http_not_found"
        else:
            event_type = "http_request"

        extra = {
            "ua": m.group("ua"),
            "ref": m.group("ref"),
            "size": m.group("size"),
            "proto": m.group("proto"),
        }

        events.append({
            "id": _eid(line),
            "ts": ts.isoformat(),
            "host": host,
            "source": "web",
            "event_type": event_type,
            "src_ip": ip,
            "user": None,
            "action": m.group("method"),
            "path": path,
            "status": status,
            "raw": line,
            "extra_json": json.dumps(extra, ensure_ascii=False),
        })
    return events
