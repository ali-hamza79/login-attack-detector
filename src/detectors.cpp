#include "detector.h"

#include <algorithm>
#include <deque>
#include <iostream>
#include <map>
#include <set>
#include <tuple>

namespace {
struct Failure {
    long long timestamp;
    string ip;
};

struct SprayingFailure {
    long long timestamp;
    string user;
};

void addUnique(vector<string>& values, const string& value, size_t limit) {
    if (values.size() >= limit ||
        find(values.begin(), values.end(), value) != values.end()) {
        return;
    }
    values.push_back(value);
}

void trimFailures(deque<Failure>& failures, long long now, int windowSeconds) {
    while (!failures.empty() &&
           now - failures.front().timestamp > windowSeconds) {
        failures.pop_front();
    }
}

void trimSprayingFailures(deque<SprayingFailure>& failures,
                          map<string, int>& userCounts,
                          long long now, int windowSeconds) {
    while (!failures.empty() &&
           now - failures.front().timestamp > windowSeconds) {
        auto count = userCounts.find(failures.front().user);
        if (count != userCounts.end()) {
            --count->second;
            if (count->second == 0) {
                userCounts.erase(count);
            }
        }
        failures.pop_front();
    }
}

void addAlert(vector<Alert>& alerts,
              set<tuple<string, string, string>>& seen,
              const string& type, const string& who, const string& uniqueKey,
              int risk, int count, long long firstTimestamp,
              long long lastTimestamp, const vector<string>& relatedIps,
              const vector<string>& relatedUsers, const string& detail,
              bool& capWarningShown) {
    if (!seen.insert(make_tuple(type, who, uniqueKey)).second) {
        return;
    }
    if (alerts.size() >= maxAlerts) {
        if (!capWarningShown) {
            cerr << "Warning: alert limit reached; remaining alerts were suppressed.\n";
            capWarningShown = true;
        }
        return;
    }

    Alert alert;
    alert.type = type;
    alert.who = who;
    alert.risk = risk;
    alert.detail = detail;
    alert.severity = severityForRisk(risk);
    alert.count = count;
    alert.firstTimestamp = firstTimestamp;
    alert.lastTimestamp = lastTimestamp;
    alert.relatedIps = relatedIps;
    alert.relatedUsers = relatedUsers;
    alerts.push_back(alert);
}

string thresholdDetail(const string& type, int count, int windowSeconds) {
    if (type == "Brute Force") {
        return "At least " + to_string(count) +
               " failed logins for this user within " +
               to_string(windowSeconds) + " seconds.";
    }
    if (type == "Password Spraying") {
        return "At least " + to_string(count) +
               " distinct users had failed logins from this IP within " +
               to_string(windowSeconds) + " seconds.";
    }
    if (type == "Success After Failures") {
        return "At least " + to_string(count) +
               " failed logins preceded a success for this user within " +
               to_string(windowSeconds) + " seconds.";
    }
    return "A success followed suspicious failed logins for this user.";
}
}

string severityForRisk(int risk) {
    if (risk >= 100) {
        return "CRITICAL";
    }
    if (risk >= 80) {
        return "HIGH";
    }
    if (risk >= 50) {
        return "MEDIUM";
    }
    return "LOW";
}

void detectEvents(const vector<LoginEvent>& events, const Settings& settings,
                  vector<Alert>& alerts) {
    alerts.clear();
    map<string, deque<Failure>> failuresByUser;
    map<string, deque<SprayingFailure>> failuresByIp;
    map<string, map<string, int>> sprayingUserCounts;
    map<string, set<string>> failedUsersByIp;
    set<string> suspiciousIps;
    set<tuple<string, string, string>> seenAlerts;
    bool capWarningShown = false;

    for (const LoginEvent& event : events) {
        if (event.status == "FAILED") {
            failedUsersByIp[event.ip].insert(event.user);

            deque<Failure>& userFailures = failuresByUser[event.user];
            trimFailures(userFailures, event.timestamp, settings.windowSeconds);
            userFailures.push_back({event.timestamp, event.ip});

            if (static_cast<int>(userFailures.size()) >= settings.bruteForceLimit) {
                vector<string> relatedIps;
                for (const Failure& failure : userFailures) {
                    addUnique(relatedIps, failure.ip, 5);
                }
                vector<string> relatedUsers{event.user};
                const int count = static_cast<int>(userFailures.size());
                addAlert(alerts, seenAlerts, "Brute Force", event.user, "",
                         bruteForceRisk, count, userFailures.front().timestamp,
                         event.timestamp, relatedIps, relatedUsers,
                         thresholdDetail("Brute Force", count,
                                         settings.windowSeconds),
                         capWarningShown);
                suspiciousIps.insert(event.ip);
            }

            deque<SprayingFailure>& ipFailures = failuresByIp[event.ip];
            map<string, int>& userCounts = sprayingUserCounts[event.ip];
            trimSprayingFailures(ipFailures, userCounts, event.timestamp,
                                 settings.sprayingWindowSeconds);
            ipFailures.push_back({event.timestamp, event.user});
            ++userCounts[event.user];

            if (static_cast<int>(userCounts.size()) >= settings.sprayingLimit) {
                vector<string> relatedUsers;
                for (const auto& entry : userCounts) {
                    addUnique(relatedUsers, entry.first, 10);
                }
                vector<string> relatedIps{event.ip};
                const int count = static_cast<int>(userCounts.size());
                addAlert(alerts, seenAlerts, "Password Spraying", event.ip, "",
                         sprayingRisk, count, ipFailures.front().timestamp,
                         event.timestamp, relatedIps, relatedUsers,
                         thresholdDetail("Password Spraying", count,
                                         settings.sprayingWindowSeconds),
                         capWarningShown);
                suspiciousIps.insert(event.ip);
            }
            continue;
        }

        deque<Failure>& userFailures = failuresByUser[event.user];
        trimFailures(userFailures, event.timestamp, settings.windowSeconds);
        if (static_cast<int>(userFailures.size()) >= settings.successFailLimit) {
            vector<string> relatedIps;
            for (const Failure& failure : userFailures) {
                addUnique(relatedIps, failure.ip, 5);
            }
            addUnique(relatedIps, event.ip, 5);
            vector<string> relatedUsers{event.user};
            const int count = static_cast<int>(userFailures.size());
            addAlert(alerts, seenAlerts, "Success After Failures", event.user, "",
                     successFailRisk, count, userFailures.front().timestamp,
                     event.timestamp, relatedIps, relatedUsers,
                     thresholdDetail("Success After Failures", count,
                                     settings.windowSeconds),
                     capWarningShown);
        }

        const auto failedUsers = failedUsersByIp.find(event.ip);
        if (suspiciousIps.find(event.ip) != suspiciousIps.end() &&
            failedUsers != failedUsersByIp.end() &&
            failedUsers->second.find(event.user) != failedUsers->second.end()) {
            vector<string> relatedIps{event.ip};
            vector<string> relatedUsers{event.user};
            addAlert(alerts, seenAlerts, "Possible Compromise", event.user,
                     event.ip, compromiseRisk, 1, event.timestamp,
                     event.timestamp, relatedIps, relatedUsers,
                     thresholdDetail("Possible Compromise", 1,
                                     settings.windowSeconds),
                     capWarningShown);
        }
    }

    sortAlerts(alerts);
}

void sortAlerts(vector<Alert>& alerts) {
    stable_sort(alerts.begin(), alerts.end(),
                [](const Alert& left, const Alert& right) {
                    return left.risk > right.risk;
                });
}
