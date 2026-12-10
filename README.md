# Login Attack Detector

![build](https://github.com/ali-hamza79/login-attack-detector/actions/workflows/build.yml/badge.svg)

## Why this project

Repeated login failures can be an early sign of a password-guessing attempt.
Reviewing authentication logs by hand makes recurring patterns easy to miss.
This command-line project demonstrates a few simple ways to summarize those
patterns and flag activity for further investigation. It is an educational
detector, not a replacement for a production security monitoring system.

## Features

- Reads simple date/time log lines and two common SSH daemon formats.
- Detects brute force, password spraying, success after failures and
  Possible Compromise correlation.
- Prints severity, timestamps, evidence, plain-language advice and next steps.
- Writes a self-contained HTML report and a review-only blocklist file.
- Supports settings, allowlists, blocklists and automated tests.

**Team:**

- Ali Hamza ([GitHub](https://github.com/ali-hamza79))
- Muhammad Yasir Khan
- Muhammad Abdullah Khan
- Hussnain

## Detection rules

| Pattern | Rule |
| --- | --- |
| Brute force | At least 5 failed logins for one user within 60 seconds |
| Password spraying | At least 4 distinct users fail from the same IP |
| Success after failures | At least 3 failed logins for one user within 60 seconds before a successful login |
| Possible Compromise | An IP already flagged for brute force or spraying later logs in successfully on an account it failed for; risk 100, CRITICAL |

Alerts are emitted as soon as a threshold is reached, so their counts are
lower bounds (for example, **at least 5**), not necessarily the final total.

## Options

| Option | Meaning |
| --- | --- |
| `--year N` | Year for traditional syslog lines that have no year. Default: the current system year. Allowed: 1970 to 2100. |
| `--config FILE` | Read limits and time windows from a settings file. |
| `--allowlist FILE` | Skip events from IP addresses listed one per line. |
| `--html FILE` | Write an additional self-contained HTML report. |
| `--blocklist FILE` | Write flagged brute-force and spraying IPs to a review-only file. The program never changes a firewall. |

Default settings in `settings.cfg`:

```text
windowSeconds=60
bruteForceLimit=5
sprayingLimit=4
sprayingWindowSeconds=600
successFailLimit=3
```

## Input formats

Simple format:

```text
2026-12-07 10:10:00 FAILED admin 198.51.100.20
```

Traditional SSH syslog format:

```text
Dec  7 10:15:32 host sshd[1234]: Failed password for admin from 198.51.100.10 port 22
```

ISO-style SSH format:

```text
2026-12-07T10:15:32.123456+05:00 host sshd[1234]: Failed password for admin from 198.51.100.10 port 22
```

## Build and run

From the project directory, compile with a C++ compiler:

```text
g++ -std=c++17 -Wall -Wextra -Wpedantic src/main.cpp src/parser.cpp src/detectors.cpp src/report.cpp src/timeutil.cpp src/advice.cpp src/output.cpp src/settings.cpp -o detector
```

On Windows, run `detector.exe`; on other platforms, run `./detector`.
To run the tests, build them without `main.cpp` and include `src` so the test
file can find `detector.h`:

```text
g++ -std=c++17 -Wall -Wextra -Wpedantic -Isrc src/parser.cpp src/detectors.cpp src/report.cpp src/timeutil.cpp src/advice.cpp src/output.cpp src/settings.cpp tests/runTests.cpp -o run-tests.exe
```

Run the detector and tests like this:

```text
detector.exe data/sample-log.txt
run-tests.exe
```

To see malformed-row handling:

```text
detector.exe data/bad-lines-log.txt
```

Each non-empty row must contain exactly five whitespace-separated fields:
`date time status user ip`. Accepted statuses are `FAILED` and `SUCCESS`, and
the time must use `HH:MM:SS`.

## Example output

Running `detector.exe data/sample-log.txt` produces:

```text
Login Attack Detector Report
Events read: 40
Bad lines skipped: 0
Alerts found: 3
Risk 90 - Success After Failures: locked_user
At least 3 failed logins preceded a success for this user within 60 seconds.
Risk 70 - Brute Force: admin
At least 5 failed logins for this user within 60 seconds.
Risk 60 - Password Spraying: 198.51.100.40
At least 4 distinct users had failed logins from this IP.
```

## Screenshots

- [Successful build](docs/screenshots/build-success.png)
- [Sample run](docs/screenshots/sample-run.png)
- [No-argument usage error](docs/screenshots/no-argument-error.png)
- [Missing-file error](docs/screenshots/missing-file-error.png)
- [Malformed-row run](docs/screenshots/bad-lines-run.png)

## Limitations

Time zones are ignored and all times are treated as one clock. Traditional
syslog lines have no year, so `--year` supplies it; logs crossing New Year can
assign the wrong year on one side of the change. Only SSH password and public
key login formats are understood. Other services and formats are ignored.

Allowlisting an IP skips all events from that address, which can hide real
attacks from it. The detector caps alerts at 1,000, so very large logs may have
additional alerts suppressed with a warning. Many users behind one shared
address can look like password spraying, and slow attacks can stay below the
time windows. All testing used fake logs. Alert details show the count at
threshold time as a lower bound. See
[docs/design-notes.txt](docs/design-notes.txt) for more.

Test details are in [docs/test-results.txt](docs/test-results.txt).
Local benchmark measurements are in [docs/benchmark.txt](docs/benchmark.txt).
