#include "detector.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <set>
#include <sstream>

namespace {
string trim(const string& text) {
    size_t first = 0;
    while (first < text.size() &&
           isspace(static_cast<unsigned char>(text[first]))) {
        ++first;
    }
    size_t last = text.size();
    while (last > first &&
           isspace(static_cast<unsigned char>(text[last - 1]))) {
        --last;
    }
    return text.substr(first, last - first);
}

bool parseWholeNumber(const string& text, int& value) {
    if (text.empty()) {
        return false;
    }
    long long parsed = 0;
    for (char character : text) {
        if (character < '0' || character > '9') {
            return false;
        }
        const int digit = character - '0';
        if (parsed > (86400 - digit) / 10) {
            return false;
        }
        parsed = parsed * 10 + digit;
    }
    value = static_cast<int>(parsed);
    return true;
}

bool assignSetting(const string& name, int value, Settings& settings) {
    if (name == "windowSeconds") {
        settings.windowSeconds = value;
    } else if (name == "bruteForceLimit") {
        settings.bruteForceLimit = value;
    } else if (name == "sprayingLimit") {
        settings.sprayingLimit = value;
    } else if (name == "sprayingWindowSeconds") {
        settings.sprayingWindowSeconds = value;
    } else if (name == "successFailLimit") {
        settings.successFailLimit = value;
    } else {
        return false;
    }
    return true;
}
}

bool loadSettings(const string& path, Settings& settings, string& error) {
    ifstream input(path);
    if (!input) {
        error = "could not open settings file '" + path + "'";
        return false;
    }

    settings = Settings{};
    string line;
    int lineNumber = 0;
    while (getline(input, line)) {
        ++lineNumber;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        const string cleaned = trim(line);
        if (cleaned.empty() || cleaned[0] == '#') {
            continue;
        }

        const size_t equals = cleaned.find('=');
        if (equals == string::npos) {
            error = "settings line " + to_string(lineNumber) +
                    " must contain '='";
            return false;
        }
        const string name = trim(cleaned.substr(0, equals));
        const string textValue = trim(cleaned.substr(equals + 1));
        int value = 0;
        if (!parseWholeNumber(textValue, value)) {
            error = "invalid value for setting '" + name +
                    "' on line " + to_string(lineNumber) +
                    ": expected a whole number in range";
            return false;
        }

        const bool isWindow = name == "windowSeconds" ||
                              name == "sprayingWindowSeconds";
        const int minimum = 1;
        const int maximum = isWindow ? 86400 : 1000;
        if (value < minimum || value > maximum) {
            error = "value for setting '" + name + "' on line " +
                    to_string(lineNumber) + " must be between " +
                    to_string(minimum) + " and " + to_string(maximum);
            return false;
        }
        if (!assignSetting(name, value, settings)) {
            error = "unknown setting '" + name + "' on line " +
                    to_string(lineNumber);
            return false;
        }
    }
    return true;
}

bool loadAllowlist(const string& path, vector<string>& ips, string& error) {
    ifstream input(path);
    if (!input) {
        error = "could not open allowlist file '" + path + "'";
        return false;
    }

    ips.clear();
    string line;
    int lineNumber = 0;
    while (getline(input, line)) {
        ++lineNumber;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.size() > maxLineLength) {
            error = "allowlist line " + to_string(lineNumber) +
                    " exceeds the maximum line length";
            return false;
        }
        const size_t comment = line.find('#');
        if (comment != string::npos) {
            line.erase(comment);
        }
        const string ip = trim(line);
        if (!ip.empty()) {
            ips.push_back(ip);
        }
    }
    return true;
}

size_t filterAllowlistedEvents(vector<LoginEvent>& events,
                               const vector<string>& ips) {
    const set<string> allowed(ips.begin(), ips.end());
    vector<LoginEvent> remaining;
    remaining.reserve(events.size());
    size_t skipped = 0;
    for (const LoginEvent& event : events) {
        if (allowed.find(event.ip) != allowed.end()) {
            ++skipped;
        } else {
            remaining.push_back(event);
        }
    }
    events.swap(remaining);
    return skipped;
}

bool writeBlocklist(const string& path, const vector<Alert>& alerts,
                    string& error) {
    ofstream output(path);
    if (!output) {
        error = "could not open blocklist file '" + path + "' for writing";
        return false;
    }

    output << "# Generated by Login Attack Detector. Review before use; "
              "this file does not change a firewall.\n";
    vector<string> ips;
    for (const Alert& alert : alerts) {
        if (alert.type != "Brute Force" &&
            alert.type != "Password Spraying") {
            continue;
        }
        for (const string& ip : alert.relatedIps) {
            if (find(ips.begin(), ips.end(), ip) == ips.end()) {
                ips.push_back(ip);
            }
        }
    }
    for (const string& ip : ips) {
        output << ip << '\n';
    }
    if (!output) {
        error = "failed while writing blocklist file '" + path + "'";
        return false;
    }
    return true;
}
