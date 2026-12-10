#include "detector.h"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>

namespace {
int passed = 0;
int failed = 0;
int temporaryFileNumber = 0;

void check(const string& name, bool ok) {
    if (ok) {
        ++passed;
    } else {
        ++failed;
        cout << "FAIL: " << name << '\n';
    }
}

string temporaryPath(const string& suffix) {
    const auto ticks = chrono::steady_clock::now().time_since_epoch().count();
    ++temporaryFileNumber;
    return (filesystem::temp_directory_path() /
            ("login-detector-" + to_string(ticks) + "-" +
             to_string(temporaryFileNumber) + suffix)).string();
}

bool writeFile(const string& path, const string& contents) {
    ofstream output(path, ios::binary);
    output << contents;
    return static_cast<bool>(output);
}

bool containsAlert(const vector<Alert>& alerts, const string& type,
                   const string& who = "") {
    for (const Alert& alert : alerts) {
        if (alert.type == type && (who.empty() || alert.who == who)) {
            return true;
        }
    }
    return false;
}

LoginEvent makeEvent(long long timestamp, const string& status,
                     const string& user, const string& ip) {
    LoginEvent event;
    event.timestamp = timestamp;
    event.status = status;
    event.user = user;
    event.ip = ip;
    return event;
}

void testTimestamps() {
    check("epoch timestamp",
          toTimestamp(1970, 1, 1, 0, 0, 0) == 0);
    check("year 2000 timestamp",
          toTimestamp(2000, 1, 1, 0, 0, 0) == 946684800);
    check("leap day timestamp",
          toTimestamp(2024, 2, 29, 12, 0, 0) == 1709208000);
    check("reference timestamp",
          toTimestamp(2026, 12, 7, 10, 15, 32) == 1796638532);
    check("format timestamp",
          formatTimestamp(1796638532) == "2026-12-07 10:15:32");
    check("leap year", isLeapYear(2024) && !isLeapYear(1900));
    check("month names",
          monthFromName("Jan") == 1 && monthFromName("Dec") == 12 &&
          monthFromName("Foo") == -1);
    check("month 13 rejected",
          toTimestamp(2026, 13, 1, 0, 0, 0) == -1);
    check("February 30 rejected",
          toTimestamp(2026, 2, 30, 0, 0, 0) == -1);
}

void testParsers() {
    LoginEvent event;
    check("simple leap-day line",
          parseLine("2024-02-29 12:00:00 FAILED alice 192.0.2.1", event) &&
          event.timestamp == 1709208000);
    check("simple invalid month rejected",
          !parseLine("2026-13-01 12:00:00 FAILED alice 192.0.2.1", event));
    check("simple invalid day rejected",
          !parseLine("2026-02-30 12:00:00 FAILED alice 192.0.2.1", event));
    check("simple bad status rejected",
          !parseLine("2026-12-07 12:00:00 UNKNOWN alice 192.0.2.1", event));

    const string bsd =
        "Dec  7 10:15:32 host sshd[1234]: Failed password for invalid user "
        "alice from 192.0.2.1 port 22 ssh2";
    check("BSD SSH format",
          parseSshdLine(bsd, 2026, event) == lineEvent &&
          event.status == "FAILED" && event.user == "alice" &&
          event.ip == "192.0.2.1" &&
          event.timestamp == 1796638532);
    const string iso =
        "2026-12-07T10:15:32.123456+05:00 host sshd[1234]: "
        "Accepted publickey for alice from 198.51.100.1 port 22 ssh2";
    check("ISO SSH format",
          parseSshdLine(iso, 2000, event) == lineEvent &&
          event.status == "SUCCESS" &&
          event.timestamp == 1796638532);
    check("malformed BSD SSH line",
          parseSshdLine("Dec  7 10:15:32 host sshd[1]: Failed password for "
                        "alice 192.0.2.1",
                        2026, event) == lineBad);
    check("invalid ISO SSH date",
          parseSshdLine("2026-02-30T10:15:32Z host sshd[1]: "
                        "Accepted password for alice from 192.0.2.1 port 22",
                        2026, event) == lineBad);
    check("unrelated SSH line ignored",
          parseSshdLine("Dec  7 10:15:32 host sshd[1]: session opened",
                        2026, event) == lineIgnored);
    check("empty SSH line ignored",
          parseSshdLine("", 2026, event) == lineIgnored);
    check("spaces SSH line ignored",
          parseSshdLine("    ", 2026, event) == lineIgnored);
    const string junk("\xff\x00", 2);
    check("junk bytes are rejected safely",
          !parseLine(junk, event) &&
          parseSshdLine(junk, 2026, event) == lineIgnored);
}

void testBoundariesAndCorrelation() {
    Settings settings;
    vector<LoginEvent> events;
    vector<Alert> alerts;
    const long long start = toTimestamp(2026, 12, 7, 10, 0, 0);
    for (int i = 0; i < 4; ++i) {
        events.push_back(makeEvent(start + i * 10, "FAILED", "boundary",
                                   "192.0.2.1"));
    }
    detectEvents(events, settings, alerts);
    check("four failures do not alert", alerts.empty());

    events.push_back(makeEvent(start + 40, "FAILED", "boundary",
                               "192.0.2.1"));
    detectEvents(events, settings, alerts);
    check("five failures alert", containsAlert(alerts, "Brute Force", "boundary"));

    events.clear();
    const int offsets[] = {0, 15, 30, 45, 61};
    for (int offset : offsets) {
        events.push_back(makeEvent(start + offset, "FAILED", "spread",
                                   "192.0.2.2"));
    }
    detectEvents(events, settings, alerts);
    check("five failures over 61 seconds do not alert",
          !containsAlert(alerts, "Brute Force", "spread"));

    events.clear();
    for (int i = 0; i < 4; ++i) {
        events.push_back(makeEvent(start + i * 10, "FAILED",
                                   "spray_user_" + to_string(i),
                                   "198.51.100.10"));
    }
    events.push_back(makeEvent(start + 50, "SUCCESS", "spray_user_0",
                               "198.51.100.10"));
    events.push_back(makeEvent(start + 60, "SUCCESS", "control_user",
                               "198.51.100.10"));
    detectEvents(events, settings, alerts);
    check("spraying detected", containsAlert(alerts, "Password Spraying",
                                             "198.51.100.10"));
    check("compromise correlation detected",
          containsAlert(alerts, "Possible Compromise", "spray_user_0"));
    check("unfailed user is not correlated",
          !containsAlert(alerts, "Possible Compromise", "control_user"));
    check("critical alert sorts first",
          !alerts.empty() && alerts.front().risk == 100);
}

void testLongLineAndSorting() {
    const string longPath = temporaryPath("-long-line.log");
    const string longUser(100000, 'u');
    const string longLine =
        "Dec  7 10:15:32 host sshd[1]: Failed password for " + longUser +
        " from 192.0.2.1 port 22 ssh2\n";
    const bool wroteLongLine = writeFile(longPath, longLine);
    vector<LoginEvent> events;
    size_t badLines = 0;
    size_t ignoredLines = 0;
    const bool loadedLongLine =
        wroteLongLine && loadLog(longPath, 2026, events, badLines, ignoredLines);
    check("100000-character username counted bad",
          loadedLongLine && badLines == 1 && events.empty());
    std::error_code removeError;
    filesystem::remove(longPath, removeError);

    const string sortedPath = temporaryPath("-sort.log");
    const string reversed =
        "2026-12-07 10:00:10 SUCCESS alice 203.0.113.1\n"
        "2026-12-07 10:00:00 FAILED alice 203.0.113.1\n";
    const bool wroteSortedFile = writeFile(sortedPath, reversed);
    const bool loadedSortedFile =
        wroteSortedFile && loadLog(sortedPath, 2026, events,
                                   badLines, ignoredLines);
    check("events sorted by timestamp",
          loadedSortedFile && events.size() == 2 &&
          events[0].timestamp < events[1].timestamp);
    filesystem::remove(sortedPath, removeError);
}

void testSettingsAndAllowlist() {
    std::error_code removeError;
    const string validPath = temporaryPath("-settings.cfg");
    const string badPath = temporaryPath("-bad-settings.cfg");
    const string rangePath = temporaryPath("-range-settings.cfg");
    const string unknownPath = temporaryPath("-unknown-settings.cfg");
    string error;
    Settings settings;
    check("valid settings loaded",
          writeFile(validPath, "# defaults can be overridden\n bruteForceLimit = 6\n") &&
          loadSettings(validPath, settings, error) &&
          settings.bruteForceLimit == 6);
    check("text setting rejected",
          writeFile(badPath, "bruteForceLimit=five\n") &&
          !loadSettings(badPath, settings, error) &&
          error.find("whole number") != string::npos);
    check("out-of-range setting rejected",
          writeFile(rangePath, "sprayingLimit=1001\n") &&
          !loadSettings(rangePath, settings, error) &&
          error.find("between 1 and 1000") != string::npos);
    check("unknown setting rejected",
          writeFile(unknownPath, "unexpected=1\n") &&
          !loadSettings(unknownPath, settings, error) &&
          error.find("unknown setting") != string::npos);

    const string allowPath = temporaryPath("-allowlist.txt");
    vector<string> allowedIps;
    vector<LoginEvent> events;
    for (int i = 0; i < 5; ++i) {
        events.push_back(makeEvent(i, "FAILED", "admin", "192.0.2.77"));
    }
    vector<Alert> alerts;
    check("allowlisted attack is skipped",
          writeFile(allowPath, "# reviewed address\n192.0.2.77\n") &&
          loadAllowlist(allowPath, allowedIps, error) &&
          filterAllowlistedEvents(events, allowedIps) == 5 &&
          events.empty());
    detectEvents(events, Settings{}, alerts);
    check("allowlisted events do not alert", alerts.empty());

    filesystem::remove(validPath, removeError);
    filesystem::remove(badPath, removeError);
    filesystem::remove(rangePath, removeError);
    filesystem::remove(unknownPath, removeError);
    filesystem::remove(allowPath, removeError);
}

void testOutputSafety() {
    check("HTML metacharacters escaped",
          htmlEscape("&<>\"'") == "&amp;&lt;&gt;&quot;&#39;");
    check("terminal control bytes replaced",
          safeText(string("a\x01") + "b\x7f") == "a?b?");
    check("terminal output capped at 80",
          safeText(string(81, 'x')).size() == 80);

    Settings settings;
    vector<LoginEvent> thresholdEvents;
    const long long thresholdStart = toTimestamp(2026, 12, 7, 10, 0, 0);
    for (int i = 0; i < 5; ++i) {
        thresholdEvents.push_back(makeEvent(
            thresholdStart + i, "FAILED", "report_user", "192.0.2.1"));
    }
    vector<Alert> thresholdAlerts;
    detectEvents(thresholdEvents, settings, thresholdAlerts);
    ostringstream reportOutput;
    streambuf* originalOutput = cout.rdbuf(reportOutput.rdbuf());
    printReport(thresholdEvents.size(), 0, 0, 0, thresholdAlerts);
    cout.rdbuf(originalOutput);
    check("report explains threshold count is at least",
          reportOutput.str().find("At least 5 failed logins") != string::npos);

    Alert alert;
    alert.type = "Brute Force";
    alert.who = "<b>x</b>";
    alert.risk = 70;
    alert.severity = "MEDIUM";
    alert.count = 5;
    alert.firstTimestamp = toTimestamp(2026, 12, 7, 10, 0, 0);
    alert.lastTimestamp = alert.firstTimestamp + 40;
    alert.relatedIps = {"192.0.2.1"};
    alert.relatedUsers = {alert.who};
    const string htmlPath = temporaryPath("-report.html");
    string error;
    bool htmlWritten = writeHtmlReport(htmlPath, {alert}, error);
    string html;
    ifstream input(htmlPath, ios::binary);
    if (input) {
        html.assign(istreambuf_iterator<char>(input), istreambuf_iterator<char>());
    }
    check("HTML report escapes untrusted username",
          htmlWritten && html.find("&lt;b&gt;x&lt;/b&gt;") != string::npos &&
          html.find("<b>x</b>") == string::npos);
    std::error_code removeError;
    filesystem::remove(htmlPath, removeError);
}

void testSshdSample() {
    vector<LoginEvent> events;
    size_t badLines = 0;
    size_t ignoredLines = 0;
    const bool loaded =
        loadLog("data/sshd-sample.log", 2026, events, badLines, ignoredLines);
    vector<Alert> alerts;
    detectEvents(events, Settings{}, alerts);
    check("SSHD sample loads without malformed lines",
          loaded && badLines == 0 && ignoredLines > 0);
    check("SSHD sample detects brute force",
          containsAlert(alerts, "Brute Force", "admin"));
    check("SSHD sample detects spraying",
          containsAlert(alerts, "Password Spraying", "203.0.113.50"));
    check("SSHD sample detects success after failures",
          containsAlert(alerts, "Success After Failures", "locked_user"));
    check("SSHD sample detects correlated compromise",
          containsAlert(alerts, "Possible Compromise", "spray_a"));
    check("SSHD near miss remains unflagged",
          !containsAlert(alerts, "Brute Force", "near_miss") &&
          !containsAlert(alerts, "Success After Failures", "near_miss"));
}
}

int main() {
    testTimestamps();
    testParsers();
    testBoundariesAndCorrelation();
    testLongLineAndSorting();
    testSettingsAndAllowlist();
    testOutputSafety();
    testSshdSample();
    cout << "Passed: " << passed << "; Failed: " << failed << '\n';
    return failed == 0 ? 0 : 1;
}
