from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Union

from notex.ingest.parsers.ssh_parser import parse_ssh_auth_log
from notex.ingest.parsers.nginx_parser import parse_nginx_access_log

def _to_text(data: Union[str, bytes, bytearray, List[str], List[bytes]]) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    if isinstance(data, (bytes, bytearray)):
        return bytes(data).decode("utf-8", errors="replace")
    if isinstance(data, list):
        out = []
        for it in data:
            if isinstance(it, str):
                out.append(it)
            elif isinstance(it, (bytes, bytearray)):
                out.append(bytes(it).decode("utf-8", errors="replace"))
            else:
                out.append(str(it))
        return "".join(out)
    return str(data)

def sniff_and_parse(path: Path, host: str = "localhost") -> List[Dict[str, Any]]:
    raw = path.read_bytes()
    text = _to_text(raw)
    name = path.name.lower()

    # Heuristics
    if "sshd" in text.lower() or "failed password" in text.lower() or "accepted password" in text.lower() or "auth" in name:
        ev = parse_ssh_auth_log(text, host=host)
        if ev:
            return ev

    if "[" in text and ("http/" in text.lower() or '"get ' in text.lower() or '"post ' in text.lower()):
        ev = parse_nginx_access_log(text, host=host)
        if ev:
            return ev

    # Fallback: try both
    ssh = parse_ssh_auth_log(text, host=host)
    web = parse_nginx_access_log(text, host=host)
    return ssh if len(ssh) >= len(web) else web
