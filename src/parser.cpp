#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <cctype>
#include "detector.h"

int timeToSeconds(const string& timeText) {
    if (timeText.length() != 8 || timeText[2] != ':' || timeText[5] != ':') {
        return -1;
    }

    for (int i = 0; i < 8; ++i) {
        if (i != 2 && i != 5 &&
            !isdigit(static_cast<unsigned char>(timeText[i]))) {
            return -1;
        }
    }

    int hours = stoi(timeText.substr(0, 2));
    int minutes = stoi(timeText.substr(3, 2));
    int seconds = stoi(timeText.substr(6, 2));

    if (hours > 23 || minutes > 59 || seconds > 59) {
        return -1;
    }

    return hours * 3600 + minutes * 60 + seconds;
}

bool parseLine(const string& line, LoginEvent& event) {
    istringstream input(line);
    string date;
    string time;
    string status;
    string user;
    string ip;
    string extra;

    if (!(input >> date >> time >> status >> user >> ip)) {
        return false;
    }

    if (input >> extra) {
        return false;
    }

    if (status != "FAILED" && status != "SUCCESS") {
        return false;
    }

    int seconds = timeToSeconds(time);
    if (seconds == -1) {
        return false;
    }

    event.date = date;
    event.time = time;
    event.seconds = seconds;
    event.status = status;
    event.user = user;
    event.ip = ip;
    return true;
}

int loadLog(const string& path, LoginEvent events[], int maxCount, int& badLines) {
    badLines = 0;
    ifstream file(path);
    if (!file) {
        return -1;
    }

    int count = 0;
    string line;
    while (getline(file, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            continue;
        }
        if (count == maxCount) {
            cerr << "Warning: event limit reached; remaining log lines were not read.\n";
            break;
        }

        LoginEvent event;
        if (parseLine(line, event)) {
            events[count] = event;
            ++count;
        } else {
            ++badLines;
        }
    }

    return count;
}
