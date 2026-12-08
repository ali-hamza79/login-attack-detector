#include <iostream>
#include "detector.h"

int main(int argc, char* argv[]) {
    if (argc < 2) {
        cerr << "Usage: detector <log-file>\n";
        return 1;
    }

    LoginEvent events[maxEvents];
    Alert alerts[maxAlerts];
    int alertCount = 0;
    int badLines = 0;

    int eventCount = loadLog(argv[1], events, maxEvents, badLines);
    if (eventCount == -1) {
        cerr << "Error: could not open log file '" << argv[1] << "'.\n";
        return 1;
    }

    detectBruteForce(events, eventCount, alerts, alertCount);
    detectSpraying(events, eventCount, alerts, alertCount);
    detectSuccessAfterFailures(events, eventCount, alerts, alertCount);
    sortAlerts(alerts, alertCount);
    printReport(eventCount, badLines, alerts, alertCount);

    return 0;
}
