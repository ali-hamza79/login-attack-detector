#include "detector.h"

#include <iostream>
#include <sstream>

namespace {
string joinSafe(const vector<string>& values, size_t limit) {
    ostringstream output;
    const size_t count = values.size() < limit ? values.size() : limit;
    for (size_t i = 0; i < count; ++i) {
        if (i != 0) {
            output << ", ";
        }
        output << safeText(values[i]);
    }
    return count == 0 ? "None" : output.str();
}

void printDisclaimer() {
    cout << "These are general first steps, follow your organization's incident "
            "process, and this tool can miss attacks and raise false alarms.\n";
}
}

void printReport(size_t eventCount, size_t badLines, size_t ignoredLines,
                 size_t allowlistedEvents, const vector<Alert>& alerts) {
    cout << "Login Attack Detector Report\n";
    cout << "Events read: " << eventCount << '\n';
    cout << "Bad lines skipped: " << badLines << '\n';
    cout << "Ignored lines: " << ignoredLines << '\n';
    cout << "Allowlisted events skipped: " << allowlistedEvents << '\n';
    cout << "Alerts found: " << alerts.size() << '\n';

    if (alerts.empty()) {
        cout << "Nothing suspicious was found.\n";
        printDisclaimer();
        return;
    }

    for (const Alert& alert : alerts) {
        const Advice advice = getAdvice(alert);
        cout << "Risk " << alert.risk << " - " << safeText(alert.type)
             << ": " << safeText(alert.who) << " [" << safeText(alert.severity)
             << "]\n";
        cout << "Severity: " << safeText(alert.severity) << '\n';
        cout << "Count: " << alert.count << '\n';
        if (!alert.detail.empty()) {
            cout << "Evidence: " << safeText(alert.detail) << '\n';
        }
        cout << "First seen: " << safeText(formatTimestamp(alert.firstTimestamp))
             << '\n';
        cout << "Last seen: " << safeText(formatTimestamp(alert.lastTimestamp))
             << '\n';
        cout << "Related IPs: " << joinSafe(alert.relatedIps, 5) << '\n';
        cout << "Related users: " << joinSafe(alert.relatedUsers, 10) << '\n';
        cout << "What happened: " << safeText(advice.what) << '\n';
        cout << "Why it matters: " << safeText(advice.why) << '\n';
        cout << "Next steps:\n";
        for (size_t i = 0; i < advice.nextSteps.size(); ++i) {
            cout << i + 1 << ". " << safeText(advice.nextSteps[i]) << '\n';
        }
    }
    printDisclaimer();
}
