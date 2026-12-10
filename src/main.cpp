#include "detector.h"

#include <chrono>
#include <ctime>
#include <iostream>

namespace {
void printUsage() {
    cerr << "Usage: detector <log-file> [--year N] [--config settings.cfg] "
            "[--allowlist allowlist.txt] [--html report.html] "
            "[--blocklist blocklist.txt]\n";
}

bool parseYear(const string& text, int& year) {
    if (text.empty()) {
        return false;
    }
    int value = 0;
    for (char character : text) {
        if (character < '0' || character > '9') {
            return false;
        }
        const int digit = character - '0';
        if (value > (2100 - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    if (value < 1970 || value > 2100) {
        return false;
    }
    year = value;
    return true;
}

bool currentSystemYear(int& year) {
    const time_t now = chrono::system_clock::to_time_t(
        chrono::system_clock::now());
    const tm* utcTime = gmtime(&now);
    if (utcTime == nullptr) {
        return false;
    }
    year = utcTime->tm_year + 1900;
    return year >= 1970 && year <= 2100;
}
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printUsage();
        return 1;
    }

    const string logPath = argv[1];
    int year = 0;
    if (!currentSystemYear(year)) {
        cerr << "Error: could not determine the current year from the system clock.\n";
        return 1;
    }

    string configPath;
    string allowlistPath;
    string htmlPath;
    string blocklistPath;
    for (int i = 2; i < argc; ++i) {
        const string option = argv[i];
        if (option != "--year" && option != "--config" &&
            option != "--allowlist" && option != "--html" &&
            option != "--blocklist") {
            cerr << "Error: unknown option '" << safeText(option) << "'.\n";
            printUsage();
            return 1;
        }
        if (i + 1 >= argc || string(argv[i + 1]).rfind("--", 0) == 0) {
            cerr << "Error: option '" << option << "' requires a value.\n";
            printUsage();
            return 1;
        }

        const string value = argv[++i];
        if (option == "--year") {
            if (!parseYear(value, year)) {
                cerr << "Error: --year must be a whole number from 1970 to 2100.\n";
                return 1;
            }
        } else if (option == "--config") {
            configPath = value;
        } else if (option == "--allowlist") {
            allowlistPath = value;
        } else if (option == "--html") {
            htmlPath = value;
        } else {
            blocklistPath = value;
        }
    }
    Settings settings;
    string error;
    if (!configPath.empty() && !loadSettings(configPath, settings, error)) {
        cerr << "Error: " << error << ".\n";
        return 1;
    }

    vector<LoginEvent> events;
    size_t badLines = 0;
    size_t ignoredLines = 0;
    if (!loadLog(logPath, year, events, badLines, ignoredLines)) {
        cerr << "Error: could not open or read log file '"
             << safeText(logPath) << "'.\n";
        return 1;
    }

    vector<string> allowedIps;
    if (!allowlistPath.empty() &&
        !loadAllowlist(allowlistPath, allowedIps, error)) {
        cerr << "Error: " << error << ".\n";
        return 1;
    }
    const size_t eventCount = events.size();
    const size_t allowlistedEvents =
        filterAllowlistedEvents(events, allowedIps);
    vector<Alert> alerts;
    detectEvents(events, settings, alerts);
    if (!htmlPath.empty() && !writeHtmlReport(htmlPath, alerts, error)) {
        cerr << "Error: " << error << ".\n";
        return 1;
    }
    if (!blocklistPath.empty() &&
        !writeBlocklist(blocklistPath, alerts, error)) {
        cerr << "Error: " << error << ".\n";
        return 1;
    }

    printReport(eventCount, badLines, ignoredLines,
                allowlistedEvents, alerts);
    return 0;
}
