#include <string>
#include "detector.h"

void addAlert(Alert alerts[], int& alertCount, const string& type,
              const string& who, int risk, const string& detail) {
    if (alertCount >= maxAlerts) {
        return;
    }

    for (int i = 0; i < alertCount; ++i) {
        if (alerts[i].type == type && alerts[i].who == who) {
            return;
        }
    }

    alerts[alertCount].type = type;
    alerts[alertCount].who = who;
    alerts[alertCount].risk = risk;
    alerts[alertCount].detail = detail;
    ++alertCount;
}

void detectBruteForce(const LoginEvent events[], int count, Alert alerts[], int& alertCount) {
    for (int i = 0; i < count; ++i) {
        if (events[i].status != "FAILED") {
            continue;
        }

        int failures = 0;
        for (int j = 0; j <= i; ++j) {
            int elapsed = events[i].seconds - events[j].seconds;
            if (events[j].status == "FAILED" &&
                events[j].user == events[i].user &&
                elapsed >= 0 && elapsed <= windowSeconds) {
                ++failures;
            }
        }

        if (failures >= bruteForceLimit) {
            addAlert(alerts, alertCount, "Brute Force", events[i].user,
                     bruteForceRisk,
                     "At least " + to_string(failures) +
                     " failed logins for this user within " +
                     to_string(windowSeconds) + " seconds.");
        }
    }
}

void detectSpraying(const LoginEvent events[], int count, Alert alerts[], int& alertCount) {
    string ips[maxEvents];
    int failureCounts[maxEvents] = {};
    int ipCount = 0;

    for (int i = 0; i < count; ++i) {
        if (events[i].status != "FAILED") {
            continue;
        }

        bool alreadyCounted = false;
        for (int j = 0; j < i; ++j) {
            if (events[j].status == "FAILED" &&
                events[j].ip == events[i].ip &&
                events[j].user == events[i].user) {
                alreadyCounted = true;
                break;
            }
        }
        if (alreadyCounted) {
            continue;
        }

        int ipIndex = 0;
        while (ipIndex < ipCount && ips[ipIndex] != events[i].ip) {
            ++ipIndex;
        }
        if (ipIndex == ipCount) {
            ips[ipCount] = events[i].ip;
            failureCounts[ipCount] = 0;
            ++ipCount;
        }

        ++failureCounts[ipIndex];
        if (failureCounts[ipIndex] >= sprayingLimit) {
            addAlert(alerts, alertCount, "Password Spraying", events[i].ip,
                     sprayingRisk,
                     "At least " + to_string(failureCounts[ipIndex]) +
                     " distinct users had failed logins from this IP.");
        }
    }
}

void detectSuccessAfterFailures(const LoginEvent events[], int count, Alert alerts[], int& alertCount) {
    for (int i = 0; i < count; ++i) {
        if (events[i].status != "SUCCESS") {
            continue;
        }

        int failures = 0;
        for (int j = 0; j < i; ++j) {
            int elapsed = events[i].seconds - events[j].seconds;
            if (events[j].status == "FAILED" &&
                events[j].user == events[i].user &&
                elapsed >= 0 && elapsed <= windowSeconds) {
                ++failures;
            }
        }

        if (failures >= successFailLimit) {
            addAlert(alerts, alertCount, "Success After Failures", events[i].user,
                     successFailRisk,
                     "At least " + to_string(failures) +
                     " failed logins preceded a success for this user within " +
                     to_string(windowSeconds) + " seconds.");
        }
    }
}
