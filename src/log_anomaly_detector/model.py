"""Learn a baseline from normal logs, then score new windows and explain them."""
from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .features import SSH_FEATURES, WEB_FEATURES, WINDOW, describe, hour_weights, windows
from .forest import IsolationForest

FEATURES = {"web": WEB_FEATURES, "ssh": SSH_FEATURES}
# only these directions are interesting: fewer errors than normal is not an alert
LOG_SCALED = {"requests", "unique_paths", "bytes_mean", "attack_words", "burst", "off_hours", "failed", "users"}
MIN_WINDOWS = 20


@dataclass
class Alert:
    ip: str
    kind: str
    start: str
    end: str
    events: int
    score: float
    severity: str
    reasons: list
    sample: list

    def to_dict(self):
        return asdict(self)


def _median(xs):
    s = sorted(xs)
    n = len(s)
    return (s[n // 2] + s[(n - 1) // 2]) / 2


def _quantile(xs, q):
    s = sorted(xs)
    return s[min(len(s) - 1, int(q * len(s)))]


class Baseline:
    def __init__(self):
        self.kinds: dict[str, dict] = {}

    @classmethod
    def learn(cls, events, seed=0):
        self = cls()
        for kind, groups in windows(events).items():
            if not groups:
                continue
            if len(groups) < MIN_WINDOWS:
                raise ValueError(f"only {len(groups)} IP windows in the {kind} baseline, need at least {MIN_WINDOWS}. Use a longer log.")
            own = [e for g in groups.values() for e in g]
            hours = hour_weights(own)
            users = sorted({e.user for e in own if e.ok and e.user})
            names = list(FEATURES[kind])
            rows = [[d[n] for n in names] for d in (describe(kind, g, hours, frozenset(users)) for g in groups.values())]
            center, spread = [], []
            for col in zip(*rows):
                med = _median(col)
                mad = 1.4826 * _median([abs(x - med) for x in col])
                # a constant feature has MAD 0; use a small floor so a tiny change is not infinite
                floor = max(0.15, 0.1 * abs(med))
                center.append(med)
                spread.append(max(mad, floor, (_quantile(col, 0.99) - med) / 3))
            forest = IsolationForest(seed=seed).fit(rows)
            scores = [forest.score(r) for r in rows]
            self.kinds[kind] = {"hours": hours, "users": users, "center": center, "spread": spread, "forest": forest,
                                "cut": _quantile(scores, 0.99), "windows": len(rows)}
        if not self.kinds:
            raise ValueError("no readable log lines in the baseline")
        return self

    def save(self, path):
        data = {k: {**v, "forest": v["forest"].to_dict()} for k, v in self.kinds.items()}
        Path(path).write_text(json.dumps({"version": 1, "window": WINDOW, "kinds": data}))

    @classmethod
    def load(cls, path):
        try:
            data = json.loads(Path(path).read_text())["kinds"]
        except (ValueError, KeyError):
            raise ValueError(f"{path} is not a baseline file") from None
        self = cls()
        self.kinds = {k: {**v, "forest": IsolationForest.from_dict(v["forest"])} for k, v in data.items()}
        return self

    def detect(self, events, sensitivity=3.5) -> list[Alert]:
        alerts = []
        for kind, groups in windows(events).items():
            b = self.kinds.get(kind)
            if not b:
                continue
            names = list(FEATURES[kind])
            by_ip: dict[str, list] = {}
            for (ip, start), group in groups.items():
                d = describe(kind, group, b["hours"], frozenset(b["users"]))
                z = {n: (d[n] - c) / s for n, c, s in zip(names, b["center"], b["spread"])}
                # "100% errors" means little when it is one request
                trust = len(group) / (len(group) + 3)
                z = {n: v * trust if "share" in FEATURES[kind][n] else v for n, v in z.items()}
                iso = b["forest"].score([d[n] for n in names])
                high = {n: v for n, v in z.items() if v >= sensitivity}
                # one strong signal, or two weaker ones that the forest also finds unusual
                weak = sum(v >= sensitivity * 0.6 for v in z.values())
                if any(v >= sensitivity * 1.6 for v in high.values()) or (high and weak >= 2 and iso > b["cut"]):
                    by_ip.setdefault(ip, []).append((start, group, d, z, iso))
            alerts += [self._merge(kind, ip, rows, sensitivity) for ip, rows in by_ip.items()]
        return sorted(alerts, key=lambda a: -a.score)

    def _merge(self, kind, ip, rows, sensitivity) -> Alert:
        """One alert per IP, not one per window."""
        top = {}
        for _, _, d, z, _ in rows:
            for n, v in z.items():
                if v >= sensitivity * 0.6 and v > top.get(n, (0, 0))[0]:
                    top[n] = (v, d[n])
        b = self.kinds[kind]
        names = list(FEATURES[kind])
        reasons = []
        for n, (_, value) in sorted(top.items(), key=lambda x: -x[1][0])[:5]:
            usual = b["center"][names.index(n)]
            if n in LOG_SCALED:
                value, usual = math.expm1(value), math.expm1(usual)
            fmt = (lambda x: f"{x:.0%}") if "share" in FEATURES[kind][n] else (lambda x: f"{x:,.1f}".removesuffix(".0"))
            flag = n in ("success_after_fail", "new_user_ok")
            reasons.append(FEATURES[kind][n] if flag else f"{FEATURES[kind][n]}: {fmt(value)} (usual {fmt(usual)})")
        z_sum = sum(min(v, 12) for v, _ in top.values())
        score = round(100 * (1 - math.exp(-z_sum / 25)))
        events = [e for _, g, *_ in rows for e in g]
        sample = list(dict.fromkeys((f"{e.method} {e.path} {e.status}" if kind == "web" else f"{'ok' if e.ok else 'failed'} {e.user}")[:120] for e in events))[:3]
        when = [datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") for t in (min(e.ts for e in events), max(e.ts for e in events))]
        severity = "high" if score >= 70 or "success_after_fail" in top else "medium" if score >= 40 else "low"
        return Alert(ip, kind, when[0], when[1], len(events), score, severity, reasons, sample)
