from __future__ import annotations

import argparse
import json
import sys

from . import Baseline, __version__, read_events


def load(paths, year):
    events, skipped = [], 0
    for p in paths:
        e, s = read_events(p, year)
        events += e
        skipped += s
    if skipped:
        print(f"note: {skipped} line(s) skipped, not an access log or sshd login line", file=sys.stderr)
    return events


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="log-anomaly-detector", description="Learn what normal logs look like and flag unusual IPs.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("train", help="learn a baseline from logs of normal days")
    t.add_argument("logs", nargs="+")
    t.add_argument("-o", "--output", default="baseline.json")
    d = sub.add_parser("detect", help="check logs against a baseline")
    d.add_argument("logs", nargs="+", help="log files, .gz is fine, '-' for stdin")
    d.add_argument("-b", "--baseline", default="baseline.json")
    d.add_argument("-s", "--sensitivity", type=float, default=3.5, help="lower finds more, default 3.5")
    d.add_argument("--json", action="store_true", help="one JSON object per line, for Wazuh or Filebeat")
    d.add_argument("--allow", action="append", default=[], metavar="IP", help="IP to ignore, can be repeated")
    for p in (t, d):
        p.add_argument("--year", type=int, help="year for syslog lines that have none (default: this year)")
    a = ap.parse_args(argv)
    try:
        events = load(a.logs, a.year)
        if a.cmd == "train":
            base = Baseline.learn(events)
            base.save(a.output)
            print(f"baseline saved to {a.output}: " + ", ".join(f"{v['windows']} {k} windows" for k, v in base.kinds.items()))
            return 0
        alerts = [x for x in Baseline.load(a.baseline).detect(events, a.sensitivity) if x.ip not in a.allow]
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    for x in alerts:
        if a.json:
            print(json.dumps({"tool": "log-anomaly-detector", **x.to_dict()}))
        else:
            print(f"{x.severity.upper():<6} {x.score:>3}  {x.ip}  {x.kind}, {x.events} events, {x.start} to {x.end}")
            for r in x.reasons:
                print(f"             - {r}")
            print(f"             e.g. {' | '.join(x.sample)}")
    if not a.json:
        print(f"{len({e.ip for e in events})} IPs checked, {len(alerts)} alert(s)")
    return int(bool(alerts))
