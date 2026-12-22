"""Group events per IP and time window, then describe each group with numbers."""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from urllib.parse import unquote

WINDOW = 600  # seconds
TOOL_AGENT = re.compile(r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wfuzz|hydra|zgrab|nuclei|python-requests|curl/|wget/|go-http-client|libwww|scrapy", re.I)
ATTACK = re.compile(
    r"\.\./|/etc/passwd|<script|union[\s+]+(?:all[\s+]+)?select|or[\s+]+1=1|sleep\(|\$\{jndi:|/\.env|/\.git/|wp-login\.php|xmlrpc\.php|/phpmyadmin|cmd=|/cgi-bin/|/actuator", re.I)

WEB_FEATURES = {
    "requests": "requests in 10 minutes", "error_share": "share of 4xx answers", "server_errors": "share of 5xx answers",
    "unique_paths": "different paths", "path_entropy": "randomness of the paths", "odd_methods": "share of requests that are not GET, POST or HEAD",
    "bytes_mean": "average answer size", "tool_agent": "share of requests from scripts and scanners", "no_agent": "share of requests without a user agent",
    "attack_words": "requests with attack patterns", "post_share": "share of POST requests", "burst": "most requests in one second", "off_hours": "requests at unusual hours",
}
SSH_FEATURES = {
    "failed": "failed logins", "fail_share": "share of failed logins", "users": "different user names", "success_after_fail": "success after several failures",
    "burst": "most attempts in one second", "off_hours": "logins at unusual hours", "new_user_ok": "successful login by a user not seen in the baseline",
}


def entropy(text: str) -> float:
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values()) if n else 0.0


def windows(events):
    """(ip, window start) -> events, per log kind"""
    out = {"web": defaultdict(list), "ssh": defaultdict(list)}
    for e in events:
        out[e.kind][e.ip, int(e.ts // WINDOW) * WINDOW].append(e)
    return out


def hour_weights(events) -> list[float]:
    """1.0 for hours that never appear in the baseline, close to 0 for busy hours."""
    count = Counter(e.hour for e in events)
    top = max(count.values(), default=1)
    # neighbours are blended in, so one quiet hour in a busy day is not 'unusual'
    smooth = [(count[(h - 1) % 24] + 2 * count[h] + count[(h + 1) % 24]) / 4 for h in range(24)]
    return [max(0.0, 1 - 10 * s / top) for s in smooth]


def describe(kind: str, group: list, hours: list[float], users=frozenset()) -> dict:
    n = len(group)
    burst = max(Counter(int(e.ts) for e in group).values())
    off = sum(hours[e.hour] for e in group)
    if kind == "ssh":
        fails = [e for e in group if not e.ok]
        streak = best = 0
        for e in sorted(group, key=lambda e: e.ts):
            if e.ok:
                best = max(best, streak)
                streak = 0
            else:
                streak += 1
        return {"failed": math.log1p(len(fails)), "fail_share": len(fails) / n, "users": math.log1p(len({e.user for e in group})),
                "success_after_fail": float(best >= 4), "burst": math.log1p(burst), "off_hours": math.log1p(off),
                "new_user_ok": float(any(e.ok and e.user not in users for e in group)) if users else 0.0}
    paths = {e.path for e in group}
    return {
        "requests": math.log1p(n), "error_share": sum(400 <= e.status < 500 for e in group) / n,
        "server_errors": sum(e.status >= 500 for e in group) / n, "unique_paths": math.log1p(len(paths)),
        "path_entropy": sum(entropy(p) for p in paths) / len(paths), "odd_methods": sum(e.method not in ("GET", "POST", "HEAD") for e in group) / n,
        "bytes_mean": math.log1p(sum(e.size for e in group) / n), "tool_agent": sum(bool(TOOL_AGENT.search(e.agent)) for e in group) / n,
        "no_agent": sum(e.agent in ("", "-") for e in group) / n,
        "attack_words": math.log1p(sum(bool(ATTACK.search(unquote(e.path))) for e in group)),
        "post_share": sum(e.method == "POST" for e in group) / n, "burst": math.log1p(burst), "off_hours": math.log1p(off),
    }
