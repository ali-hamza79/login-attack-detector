#include <iostream>
#include "detector.h"

void sortAlerts(Alert alerts[], int alertCount) {
    for (int end = alertCount - 1; end > 0; --end) {
        bool swapped = false;
        for (int i = 0; i < end; ++i) {
            if (alerts[i].risk < alerts[i + 1].risk) {
                Alert temporary = alerts[i];
                alerts[i] = alerts[i + 1];
                alerts[i + 1] = temporary;
                swapped = true;
            }
        }
        if (!swapped) {
            break;
        }
    }
}

void printReport(int eventCount, int badLines, const Alert alerts[], int alertCount) {
    cout << "Login Attack Detector Report\n";
    cout << "Events read: " << eventCount << '\n';
    cout << "Bad lines skipped: " << badLines << '\n';
    cout << "Alerts found: " << alertCount << '\n';

    if (alertCount == 0) {
        cout << "Nothing suspicious was found.\n";
        return;
    }

    for (int i = 0; i < alertCount; ++i) {
        cout << "Risk " << alerts[i].risk << " - " << alerts[i].type
             << ": " << alerts[i].who << '\n';
        cout << alerts[i].detail << '\n';
    }
}
