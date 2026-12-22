"""Detection rate and false alarms over several random log sets. Run: python evaluation/evaluate.py"""
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE.parent / "src"), str(HERE)]
import make_logs  # noqa: E402

from log_anomaly_detector import Baseline, read_events  # noqa: E402

NAMES = {10: "folder brute force", 11: "SQL injection", 12: "web password guessing", 13: "night scraping", 14: "slow file probe",
         20: "ssh user guessing", 21: "ssh break-in"}


def run(seeds=range(100, 110)):
    found, false_alarms, normal_ips, n = Counter(), 0, 0, 0
    for seed in seeds:
        n += 1
        with tempfile.TemporaryDirectory() as d:
            make_logs.main(d, seed)

            def load(kind):
                return [e for log in ("access", "auth") for e in read_events(f"{d}/{log}-{kind}.log", 2026)[0]]
            base = Baseline.learn(load("normal"))
            events = load("attack")
        for a in base.detect(events):
            if a.ip.startswith("203.0.113."):
                found[int(a.ip.rsplit(".", 1)[1])] += 1
            else:
                false_alarms += 1
        normal_ips += len({e.ip for e in events if not e.ip.startswith("203.")})
    return found, false_alarms, normal_ips, n


if __name__ == "__main__":
    found, false_alarms, normal_ips, n = run()
    for key, name in NAMES.items():
        print(f"{name:<24}{found[key]}/{n} found")
    print(f"false alarms: {false_alarms} of {normal_ips} normal IPs ({false_alarms / normal_ips:.2%})")
