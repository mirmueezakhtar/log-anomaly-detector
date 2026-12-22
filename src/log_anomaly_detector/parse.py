"""Parse nginx/apache access logs and sshd auth logs into events."""
from __future__ import annotations

import gzip
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone

WEB = re.compile(
    r'^(?:\S+:\d+ )?(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?')
SSH = re.compile(r"^(?P<ts>\w{3}\s+\d+ [\d:]{8}|\d{4}-\d\d-\d\dT[\d:.]+(?:[+-][\d:]+|Z)?) \S+ sshd(?:-session)?\[\d+\]: (?P<msg>.*)$")
SSH_FAIL = re.compile(r"Failed (?P<how>\S+) for (?:(?P<bad>invalid user) )?(?P<user>.*?) from (?P<ip>\S+) port \d+")
SSH_OK = re.compile(r"Accepted (?P<how>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")


@dataclass
class Event:
    kind: str       # "web" or "ssh"
    ip: str
    ts: float
    hour: int
    ok: bool
    method: str = ""
    path: str = ""
    status: int = 0
    size: int = 0
    agent: str = ""
    user: str = ""


def parse_line(line: str, year: int | None = None) -> Event | None:
    m = WEB.match(line)
    if m:
        try:
            t = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            return None
        parts = m["req"].split(" ")
        method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("BAD", m["req"])
        status = int(m["status"])
        return Event("web", m["ip"], t.timestamp(), t.hour, status < 400, method, path, status,
                     0 if m["size"] == "-" else int(m["size"]), m["ua"] or "")
    m = SSH.match(line)
    if m:
        hit = SSH_FAIL.search(m["msg"]) or SSH_OK.search(m["msg"])
        if not hit:
            return None
        raw = m["ts"]
        if raw[0].isdigit():
            t = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        else:  # syslog has no year
            t = datetime.strptime(f"{year or datetime.now().year} {raw}", "%Y %b %d %H:%M:%S")
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return Event("ssh", hit["ip"], t.timestamp(), t.hour, hit.re is SSH_OK, method=hit["how"], user=hit["user"])
    return None


def read_events(path: str, year=None):
    """(events, skipped line count). '-' is stdin and .gz works too."""
    if path == "-":
        lines = sys.stdin
    elif path.endswith(".gz"):
        lines = gzip.open(path, "rt", encoding="utf-8", errors="replace")
    else:
        lines = open(path, encoding="utf-8", errors="replace")
    events, skipped = [], 0
    with lines:
        for line in lines:
            if line.strip():
                e = parse_line(line, year)
                if e:
                    events.append(e)
                else:
                    skipped += 1
    return events, skipped
