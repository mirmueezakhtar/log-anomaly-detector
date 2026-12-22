import json
import random
import sys
from pathlib import Path

import pytest

from log_anomaly_detector import Baseline, IsolationForest, parse_line, read_events
from log_anomaly_detector.cli import main
from log_anomaly_detector.features import describe, hour_weights
from log_anomaly_detector.forest import average_path

ROOT = Path(__file__).parent.parent
EX = ROOT / "examples"
NORMAL = [str(EX / "access-normal.log"), str(EX / "auth-normal.log")]
ATTACK = [str(EX / "access-attack.log"), str(EX / "auth-attack.log")]


@pytest.fixture(scope="module")
def base():
    return Baseline.learn([e for p in NORMAL for e in read_events(p, 2026)[0]])


def test_parse_combined_and_common_format():
    e = parse_line('1.2.3.4 - bob [03/Dec/2026:10:00:01 +0500] "GET /a?x=1 HTTP/1.1" 404 12 "-" "curl/8"')
    assert (e.ip, e.path, e.status, e.agent, e.hour, e.ok) == ("1.2.3.4", "/a?x=1", 404, "curl/8", 10, False)
    assert parse_line('1.2.3.4 - - [03/Dec/2026:10:00:01 +0000] "GET / HTTP/1.0" 200 -').size == 0


def test_parse_garbage_request_and_quotes():
    assert parse_line('::1 - - [03/Dec/2026:10:00:01 +0000] "\\x16\\x03\\x01" 400 0 "-" "-"').method == "BAD"
    assert parse_line('1.1.1.1 - - [03/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 5 "-" "a \\"b\\" c"').agent == 'a \\"b\\" c'
    assert parse_line("hello world") is None


def test_parse_sshd_lines():
    e = parse_line("Dec  3 02:10:00 h sshd[1]: Failed password for invalid user root from 9.9.9.9 port 5 ssh2", 2026)
    assert (e.user, e.ok, e.hour) == ("root", False, 2)
    e = parse_line("2026-12-03T02:10:00.123+05:00 h sshd-session[1]: Accepted publickey for me from 9.9.9.9 port 5 ssh2: ED25519")
    assert (e.user, e.ok) == ("me", True)
    assert parse_line("Dec  3 02:10:00 h sshd[1]: Connection closed by 1.1.1.1 port 1", 2026) is None


def test_forest_finds_the_outlier():
    rng = random.Random(3)
    rows = [[rng.gauss(0, 1), rng.gauss(0, 1)] for _ in range(300)]
    f = IsolationForest(seed=1).fit(rows)
    assert f.score([9, 9]) > 0.65 > 0.55 > f.score([0, 0])
    assert average_path(1) == 0 and 9 < average_path(256) < 11
    again = IsolationForest.from_dict(json.loads(json.dumps(f.to_dict())))
    assert again.score([1, 2]) == f.score([1, 2])


def test_every_injected_attack_is_found(base):
    alerts = base.detect([e for p in ATTACK for e in read_events(p, 2026)[0]])
    assert {f"203.0.113.{n}" for n in (10, 11, 12, 13, 14, 20, 21)} <= {a.ip for a in alerts}
    assert sum(not a.ip.startswith("203.") for a in alerts) <= 4
    broken_in = next(a for a in alerts if a.ip == "203.0.113.21")
    assert broken_in.severity == "high" and "success after several failures" in broken_in.reasons


def test_one_request_with_404_is_not_an_alert(base):
    line = '10.1.1.1 - - [03/Dec/2026:12:00:01 +0000] "GET /old HTTP/1.1" 404 12 "-" "Mozilla/5.0"'
    assert base.detect([parse_line(line)]) == []


def test_hours(base):
    events, _ = read_events(NORMAL[0])
    w = hour_weights(events)
    assert w[3] == 1.0 and w[11] == 0.0


def test_describe_ssh_success_after_fail():
    line = "Dec  3 02:10:{:02d} h sshd[1]: {} password for me from 9.9.9.9 port 5 ssh2"
    group = [parse_line(line.format(i, "Failed"), 2026) for i in range(4)] + [parse_line(line.format(9, "Accepted"), 2026)]
    assert describe("ssh", group, [0] * 24)["success_after_fail"] == 1
    assert describe("ssh", group[1:], [0] * 24)["success_after_fail"] == 0


def test_small_baseline_is_refused():
    with pytest.raises(ValueError, match="longer log"):
        Baseline.learn([parse_line('1.2.3.4 - - [03/Dec/2026:10:00:01 +0000] "GET / HTTP/1.0" 200 -')])
    with pytest.raises(ValueError, match="no readable"):
        Baseline.learn([])


def test_cli(tmp_path, capsys):
    b = str(tmp_path / "b.json")
    assert main(["train", *NORMAL, "-o", b, "--year", "2026"]) == 0
    capsys.readouterr()
    assert main(["detect", *ATTACK, "-b", b, "--json", "--allow", "203.0.113.10", "--year", "2026"]) == 1
    rows = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert rows and "203.0.113.10" not in {r["ip"] for r in rows}
    assert main(["detect", "/no/file", "-b", b]) == 2
    (tmp_path / "x.json").write_text("{}")
    assert main(["detect", *ATTACK, "-b", str(tmp_path / "x.json")]) == 2


def test_generator_is_repeatable(tmp_path):
    sys.path.insert(0, str(ROOT / "evaluation"))
    import make_logs
    make_logs.main(tmp_path / "a", 5)
    make_logs.main(tmp_path / "b", 5)
    assert (tmp_path / "a/access-attack.log").read_text() == (tmp_path / "b/access-attack.log").read_text()
