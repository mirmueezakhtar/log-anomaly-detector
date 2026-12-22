"""Write sample logs: two normal days and one day with injected attacks.

Attackers use the 203.0.113.x range, everyone else is normal, so the result can be checked.
"""
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PAGES = ["/", "/about", "/courses", "/courses/ai", "/courses/networks", "/news", "/news/42", "/contact", "/login", "/assets/app.js",
         "/assets/style.css", "/img/logo.png", "/img/campus.jpg", "/search?q=fees", "/search?q=admission", "/downloads/form.pdf"]
AGENTS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0", "Mozilla/5.0 (Linux; Android 15) Chrome/142.0 Mobile",
          "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Safari/604.1", "Mozilla/5.0 (X11; Linux x86_64) Firefox/145.0"]
USERS = ["mueez", "deploy", "backup", "sana"]


def web(t, ip, method, path, status, size, agent):
    return t, f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'


def ssh(t, ip, user, ok, invalid=False):
    what = f"Accepted publickey for {user}" if ok else f"Failed password for {'invalid user ' if invalid else ''}{user}"
    return t, f"{t:%b} {t.day:>2} {t:%H:%M:%S} web01 sshd[{1000 + t.second}]: {what} from {ip} port {40000 + t.minute} ssh2"


def normal_day(day, rng, visitors=350):
    w, s = [], []
    for _ in range(visitors):
        # office and evening traffic, almost nothing between 1 and 6
        hour = rng.choices(range(24), [1, 0, 0, 0, 0, 0, 2, 5, 9, 12, 12, 11, 10, 10, 11, 10, 9, 8, 8, 9, 10, 8, 5, 2])[0]
        t = day + timedelta(hours=hour, seconds=rng.randint(0, 3599))
        ip, agent = f"10.{rng.randint(0, 9)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}", rng.choice(AGENTS)
        for _ in range(max(1, int(rng.gauss(9, 6)))):
            path = rng.choice(PAGES)
            status = rng.choices([200, 304, 404, 500], [88, 8, 3.5, 0.5])[0]
            post = path == "/login" and rng.random() < 0.6
            w.append(web(t, ip, "POST" if post else "GET", path, status, rng.randint(400, 60000), agent))
            t += timedelta(seconds=rng.expovariate(1 / 12))
    for _ in range(45):
        t = day + timedelta(hours=rng.randint(7, 22), seconds=rng.randint(0, 3599))
        user, ip = rng.choice(USERS), f"10.0.0.{rng.randint(2, 30)}"
        for _ in range(rng.choices([0, 1, 2], [80, 15, 5])[0]):  # people mistype too
            s.append(ssh(t, ip, user, False))
            t += timedelta(seconds=rng.randint(3, 9))
        s.append(ssh(t, ip, user, True))
    return w, s


def attacks(day, rng):
    w, s = [], []

    def at(h, m=0):
        return day + timedelta(hours=h, minutes=m)
    t = at(14, 5)  # folder brute force
    for i in range(400):
        w.append(web(t, "203.0.113.10", "GET", "/" + "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=9)), 404, 162, "gobuster/3.6"))
        t += timedelta(seconds=0.2)
    t = at(11, 20)  # SQL injection with a browser user agent
    for i in range(25):
        w.append(web(t, "203.0.113.11", "GET", f"/search?q=1%27%20UNION%20SELECT%20{i},2,3--", rng.choice([200, 500]), 900, AGENTS[0]))
        t += timedelta(seconds=9)
    t = at(16)  # password guessing on the web login
    for i in range(120):
        w.append(web(t, "203.0.113.12", "POST", "/login", 401, 310, AGENTS[1]))
        t += timedelta(seconds=2)
    t = at(3, 30)  # copying the whole site at night
    for i in range(300):
        w.append(web(t, "203.0.113.13", "GET", f"/news/{i}", 200, 24000, "python-requests/2.32"))
        t += timedelta(seconds=1)
    t = at(13)  # slow probe for secret files, only 8 requests
    for path in ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/actuator/env", "/.env.bak", "/cgi-bin/test", "/xmlrpc.php"]:
        w.append(web(t, "203.0.113.14", "GET", path, 404, 162, AGENTS[3]))
        t += timedelta(seconds=40)
    t = at(2, 10)  # ssh guessing of many users
    for i in range(80):
        s.append(ssh(t, "203.0.113.20", rng.choice(["root", "admin", "test", "oracle", "ubuntu", "git", "pi"]), False, True))
        t += timedelta(seconds=4)
    t = at(15, 40)  # ssh guessing that works
    for i in range(12):
        s.append(ssh(t, "203.0.113.21", "deploy", False))
        t += timedelta(seconds=6)
    s.append(ssh(t, "203.0.113.21", "deploy", True))
    return w, s


def write(path, rows):
    path.write_text("\n".join(line for _, line in sorted(rows, key=lambda r: r[0])) + "\n")


def main(out="examples", seed=1):
    rng, out = random.Random(seed), Path(out)
    out.mkdir(exist_ok=True)
    day = datetime(2026, 12, 1, tzinfo=timezone.utc)
    w1, s1 = normal_day(day, rng)
    w2, s2 = normal_day(day + timedelta(days=1), rng)
    write(out / "access-normal.log", w1 + w2)
    write(out / "auth-normal.log", s1 + s2)
    w3, s3 = normal_day(day + timedelta(days=2), rng)
    wa, sa = attacks(day + timedelta(days=2), rng)
    write(out / "access-attack.log", w3 + wa)
    write(out / "auth-attack.log", s3 + sa)


if __name__ == "__main__":
    main(*sys.argv[1:2])
