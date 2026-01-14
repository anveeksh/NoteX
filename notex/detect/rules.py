from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List

import yaml

from notex.storage import db

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"

@dataclass
class Rule:
    id: str
    name: str
    enabled: bool
    severity: str
    confidence: float
    summary: str
    match: Dict[str, Any]

def load_rules() -> List[Rule]:
    rules: List[Rule] = []
    for p in sorted(RULES_DIR.glob("*.yml")):
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        if not data:
            continue
        rules.append(Rule(
            id=data["id"],
            name=data.get("name", data["id"]),
            enabled=bool(data.get("enabled", True)),
            severity=data.get("severity", "medium"),
            confidence=float(data.get("confidence", 0.7)),
            summary=str(data.get("summary", "")),
            match=dict(data.get("match", {})),
        ))
    return rules

def _bucket(ts_iso: str, minutes: int) -> str:
    dt = datetime.fromisoformat(ts_iso.replace("Z", "+00:00"))
    epoch = int(dt.timestamp())
    bucket = (epoch // (minutes * 60)) * (minutes * 60)
    return datetime.fromtimestamp(bucket, tz=timezone.utc).isoformat()

def run_all() -> Dict[str, int]:
    db.init_db()
    rules = load_rules()
    created = 0

    for r in rules:
        if not r.enabled:
            continue
        if r.id == "SSH_BRUTE_FORCE":
            created += _rule_ssh_bruteforce(r)
        elif r.id == "WEB_SCAN_404":
            created += _rule_web_scan_404(r)
        elif r.id == "CORR_SSH_BRUTEFORCE_THEN_SUCCESS":
            created += _corr_ssh_bruteforce_then_success(r)

    return {"alerts_created": created}

def _rule_ssh_bruteforce(rule: Rule) -> int:
    cond = rule.match.get("condition", {})
    within = int(cond.get("within_minutes", 5))
    threshold = int(cond.get("count_gte", 10))

    newest = db.newest_event_ts()
    if not newest:
        return 0
    end = datetime.fromisoformat(newest.replace("Z", "+00:00"))
    start = end - timedelta(minutes=within)

    rows = db.query_events(
        where_sql="source='ssh' AND event_type='auth_fail' AND ts BETWEEN ? AND ? AND src_ip IS NOT NULL",
        params=(start.isoformat(), end.isoformat()),
        limit=50000
    )

    by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for e in rows:
        by_ip.setdefault(e.get("src_ip") or "unknown", []).append(e)

    created = 0
    for ip, items in by_ip.items():
        if ip == "unknown" or len(items) < threshold:
            continue
        ts_first = items[-1]["ts"]
        ts_last = items[0]["ts"]

        alert = {
            "id": str(uuid.uuid4()),
            "ts_first": ts_first,
            "ts_last": ts_last,
            "severity": rule.severity,
            "rule_id": rule.id,
            "entity": ip,
            "count": len(items),
            "confidence": rule.confidence,
            "summary": rule.summary or "Multiple failed SSH logins from the same IP in a short time window",
            "details_json": json.dumps({"sample_raw": [i["raw"] for i in items[:5]]}, ensure_ascii=False),
            "ts_bucket": _bucket(ts_last, within),
        }
        if db.insert_alert(alert):
            created += 1
    return created

def _rule_web_scan_404(rule: Rule) -> int:
    cond = rule.match.get("condition", {})
    within = int(cond.get("within_minutes", 5))
    threshold = int(cond.get("count_gte", 12))

    newest = db.newest_event_ts()
    if not newest:
        return 0
    end = datetime.fromisoformat(newest.replace("Z", "+00:00"))
    start = end - timedelta(minutes=within)

    rows = db.query_events(
        where_sql="source='web' AND event_type='http_not_found' AND ts BETWEEN ? AND ? AND src_ip IS NOT NULL",
        params=(start.isoformat(), end.isoformat()),
        limit=50000
    )

    by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for e in rows:
        by_ip.setdefault(e.get("src_ip") or "unknown", []).append(e)

    created = 0
    for ip, items in by_ip.items():
        if ip == "unknown" or len(items) < threshold:
            continue
        unique_paths = sorted({i.get("path") for i in items if i.get("path")})[:30]
        ts_first = items[-1]["ts"]
        ts_last = items[0]["ts"]

        alert = {
            "id": str(uuid.uuid4()),
            "ts_first": ts_first,
            "ts_last": ts_last,
            "severity": rule.severity,
            "rule_id": rule.id,
            "entity": ip,
            "count": len(items),
            "confidence": rule.confidence,
            "summary": rule.summary or "High volume of 404 responses from one IP (possible scanning)",
            "details_json": json.dumps({"unique_paths": unique_paths}, ensure_ascii=False),
            "ts_bucket": _bucket(ts_last, within),
        }
        if db.insert_alert(alert):
            created += 1
    return created

def _corr_ssh_bruteforce_then_success(rule: Rule) -> int:
    cond = rule.match.get("condition", {})
    within = int(cond.get("within_minutes", 10))
    fail_threshold = int(cond.get("fail_count_gte", 10))

    newest = db.newest_event_ts()
    if not newest:
        return 0
    end = datetime.fromisoformat(newest.replace("Z", "+00:00"))
    start = end - timedelta(minutes=within)

    fails = db.query_events(
        where_sql="source='ssh' AND event_type='auth_fail' AND ts BETWEEN ? AND ? AND src_ip IS NOT NULL",
        params=(start.isoformat(), end.isoformat()),
        limit=50000
    )
    succ = db.query_events(
        where_sql="source='ssh' AND event_type='auth_success' AND ts BETWEEN ? AND ? AND src_ip IS NOT NULL",
        params=(start.isoformat(), end.isoformat()),
        limit=50000
    )

    fail_by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for e in fails:
        fail_by_ip.setdefault(e["src_ip"], []).append(e)
    succ_by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for e in succ:
        succ_by_ip.setdefault(e["src_ip"], []).append(e)

    created = 0
    for ip, fail_items in fail_by_ip.items():
        if len(fail_items) < fail_threshold or ip not in succ_by_ip:
            continue

        last_fail_ts = datetime.fromisoformat(fail_items[0]["ts"].replace("Z", "+00:00"))
        first_succ_ts = datetime.fromisoformat(succ_by_ip[ip][-1]["ts"].replace("Z", "+00:00"))
        if first_succ_ts < last_fail_ts:
            continue

        user = succ_by_ip[ip][-1].get("user")
        ts_first = fail_items[-1]["ts"]
        ts_last = succ_by_ip[ip][0]["ts"]

        alert = {
            "id": str(uuid.uuid4()),
            "ts_first": ts_first,
            "ts_last": ts_last,
            "severity": rule.severity,
            "rule_id": rule.id,
            "entity": ip,
            "count": len(fail_items) + len(succ_by_ip[ip]),
            "confidence": rule.confidence,
            "summary": rule.summary or "Possible account compromise: brute force followed by successful SSH login",
            "details_json": json.dumps({"user": user, "fail_count": len(fail_items), "success_count": len(succ_by_ip[ip])}, ensure_ascii=False),
            "ts_bucket": _bucket(ts_last, within),
        }
        if db.insert_alert(alert):
            created += 1
    return created
