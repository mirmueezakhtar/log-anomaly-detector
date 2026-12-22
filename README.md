# log-anomaly-detector

![tests](https://github.com/mirmueezakhtar/log-anomaly-detector/actions/workflows/tests.yml/badge.svg)

Show it a few normal days of your nginx, Apache or SSH logs. After that it reads new logs and tells you which IPs behave differently, and in what way. No signatures to update, no server to run, no dependencies.

```
$ log-anomaly-detector train examples/access-normal.log examples/auth-normal.log
baseline saved to baseline.json: 820 web windows, 90 ssh windows

$ log-anomaly-detector detect examples/access-attack.log examples/auth-attack.log --year 2026
HIGH    78  203.0.113.20  ssh, 80 events, 2026-12-03T02:10:00Z to 2026-12-03T02:15:16Z
             - logins at unusual hours: 80 (usual 0)
             - failed logins: 80 (usual 0)
             - different user names: 7 (usual 1)
             - share of failed logins: 100% (usual 0%)
             e.g. failed oracle | failed ubuntu | failed admin
...
381 IPs checked, 8 alert(s)
```

Every alert has the numbers next to the usual value, so you can judge it without opening the log.

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/log-anomaly-detector
```

## Use it on a server

```bash
# learn from last week (pick days without incidents)
log-anomaly-detector train /var/log/nginx/access.log.{2,3,4,5}.gz /var/log/auth.log.1 -o /etc/lad.json

# every 10 minutes from cron
log-anomaly-detector detect /var/log/nginx/access.log /var/log/auth.log -b /etc/lad.json --json >> /var/log/lad.json
```

`--json` prints one object per line, which Wazuh (`<log_format>json</log_format>`) and Filebeat read directly. For Wazuh this rule is enough to start:

```xml
<rule id="100500" level="10">
  <decoded_as>json</decoded_as>
  <field name="tool">log-anomaly-detector</field>
  <description>Unusual behaviour from $(ip)</description>
</rule>
```

| Option of `detect` | Meaning |
|---|---|
| `-b FILE` | baseline file, default `baseline.json` |
| `-s NUMBER` | sensitivity, default 3.5. Lower finds more and gives more false alarms |
| `--allow IP` | ignore your monitoring server or office IP |
| `--json` | one JSON object per alert |
| `--year YEAR` | syslog lines have no year, the current one is used by default |

Exit code: 0 nothing found, 1 alerts, 2 error.

## How it works

1. **Parse.** Access logs in common or combined format, and sshd login lines from `auth.log` or the journal.
2. **Group.** Events are grouped per IP in 10 minute windows.
3. **Describe.** Each web window becomes 13 numbers (requests, share of 4xx, different paths, randomness of the paths, attack patterns, burst, unusual hours, ...), each SSH window 7 numbers.
4. **Learn.** For each number the baseline keeps the median and the spread. An isolation forest, written from scratch in `forest.py`, learns which combinations are common.
5. **Compare.** An IP is reported when one number is far outside the usual range, or when a few are somewhat outside and the forest also finds the combination rare. Median based statistics are used so that a few bad lines in the training logs do not spoil the baseline.

Percentages from very few requests count less. One visitor with one broken link is "100% errors" but not an attack.

## Does it work

`python evaluation/evaluate.py` builds 10 random log sets, each with two normal days and one day with 7 injected attacks:

```
folder brute force      10/10 found
SQL injection           10/10 found
web password guessing   10/10 found
night scraping          10/10 found
slow file probe         10/10 found
ssh user guessing       10/10 found
ssh break-in            10/10 found
false alarms: 11 of 3733 normal IPs (0.29%)
```

These logs are simulated by `make_logs.py`, so the attacks are clear and normal users are well behaved. Expect more false alarms on a real server, mostly from crawlers and night workers. Start with `--allow` for the ones you know.

## Limitations

- An attacker who spreads requests over hundreds of IPs looks like many normal visitors.
- One careful request with a valid login is not visible in this data.
- If an attack is in the training logs, it becomes part of "normal".
- Behind a proxy or CDN, make sure the log has the real client IP, otherwise everything comes from one address.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT
