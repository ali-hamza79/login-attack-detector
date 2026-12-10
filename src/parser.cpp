#include "detector.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace {
bool parseDigits(const string& text, int& value) {
    if (text.empty()) {
        return false;
    }

    value = 0;
    for (char character : text) {
        if (!isdigit(static_cast<unsigned char>(character))) {
            return false;
        }
        value = value * 10 + character - '0';
    }
    return true;
}

bool parseDateAndTime(const string& date, const string& time,
                      int& year, int& month, int& day,
                      int& hour, int& minute, int& second) {
    if (date.size() != 10 || date[4] != '-' || date[7] != '-' ||
        !parseDigits(date.substr(0, 4), year) ||
        !parseDigits(date.substr(5, 2), month) ||
        !parseDigits(date.substr(8, 2), day) ||
        timeToSeconds(time) < 0) {
        return false;
    }

    hour = (time[0] - '0') * 10 + time[1] - '0';
    minute = (time[3] - '0') * 10 + time[4] - '0';
    second = (time[6] - '0') * 10 + time[7] - '0';
    return toTimestamp(year, month, day, hour, minute, second) >= 0;
}

bool parseSshdTimestamp(const string& line, int suppliedYear,
                        string& date, string& time, long long& timestamp) {
    int year = suppliedYear;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;

    if (line.size() >= 19 && line[4] == '-' && line[7] == '-' &&
        line[10] == 'T' && line[13] == ':' && line[16] == ':') {
        date = line.substr(0, 10);
        time = line.substr(11, 8);
        if (!parseDateAndTime(date, time, year, month, day,
                              hour, minute, second)) {
            return false;
        }
    } else {
        istringstream prefix(line);
        string monthName;
        string dayText;
        if (!(prefix >> monthName >> dayText >> time)) {
            return false;
        }
        month = monthFromName(monthName);
        if (month < 1 || !parseDigits(dayText, day) ||
            timeToSeconds(time) < 0) {
            return false;
        }

        hour = (time[0] - '0') * 10 + time[1] - '0';
        minute = (time[3] - '0') * 10 + time[4] - '0';
        second = (time[6] - '0') * 10 + time[7] - '0';
        if (toTimestamp(year, month, day, hour, minute, second) < 0) {
            return false;
        }

        ostringstream dateText;
        dateText << year << '-' << (month < 10 ? "0" : "") << month << '-'
                 << (day < 10 ? "0" : "") << day;
        date = dateText.str();
    }

    timestamp = toTimestamp(year, month, day, hour, minute, second);
    return timestamp >= 0;
}

bool validIpToken(const string& ip) {
    if (ip.empty() || ip.size() > 45) {
        return false;
    }
    for (char character : ip) {
        const unsigned char value = static_cast<unsigned char>(character);
        if (!(isdigit(value) || (value >= 'a' && value <= 'f') ||
              (value >= 'A' && value <= 'F') ||
              character == '.' || character == ':')) {
            return false;
        }
    }
    return true;
}

bool readBoundedLine(ifstream& file, string& line, bool& tooLong) {
    line.clear();
    tooLong = false;
    bool readAny = false;
    char character = '\0';
    while (file.get(character)) {
        readAny = true;
        if (character == '\n') {
            return true;
        }
        if (line.size() < maxLineLength) {
            line.push_back(character);
        } else {
            tooLong = true;
        }
    }
    return readAny;
}
}

int timeToSeconds(const string& timeText) {
    if (timeText.size() != 8 || timeText[2] != ':' || timeText[5] != ':') {
        return -1;
    }

    for (size_t i = 0; i < timeText.size(); ++i) {
        if (i != 2 && i != 5 &&
            !isdigit(static_cast<unsigned char>(timeText[i]))) {
            return -1;
        }
    }

    const int hours = (timeText[0] - '0') * 10 + timeText[1] - '0';
    const int minutes = (timeText[3] - '0') * 10 + timeText[4] - '0';
    const int seconds = (timeText[6] - '0') * 10 + timeText[7] - '0';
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

    if (!(input >> date >> time >> status >> user >> ip) || input >> extra ||
        (status != "FAILED" && status != "SUCCESS")) {
        return false;
    }

    int year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    if (!parseDateAndTime(date, time, year, month, day,
                          hour, minute, second)) {
        return false;
    }

    event.date = date;
    event.time = time;
    event.timestamp = toTimestamp(year, month, day, hour, minute, second);
    event.status = status;
    event.user = user;
    event.ip = ip;
    return true;
}

LineResult parseSshdLine(const string& line, int year, LoginEvent& event) {
    static const string failedMarker = "Failed password for ";
    static const string acceptedPasswordMarker = "Accepted password for ";
    static const string acceptedKeyMarker = "Accepted publickey for ";

    size_t markerPosition = string::npos;
    size_t markerLength = 0;
    string status;
    const size_t failedPosition = line.find(failedMarker);
    const size_t passwordPosition = line.find(acceptedPasswordMarker);
    const size_t keyPosition = line.find(acceptedKeyMarker);

    if (failedPosition != string::npos) {
        markerPosition = failedPosition;
        markerLength = failedMarker.size();
        status = "FAILED";
    }
    if (passwordPosition != string::npos &&
        passwordPosition < markerPosition) {
        markerPosition = passwordPosition;
        markerLength = acceptedPasswordMarker.size();
        status = "SUCCESS";
    }
    if (keyPosition != string::npos && keyPosition < markerPosition) {
        markerPosition = keyPosition;
        markerLength = acceptedKeyMarker.size();
        status = "SUCCESS";
    }
    if (markerPosition == string::npos) {
        return lineIgnored;
    }

    string date;
    string time;
    long long timestamp = 0;
    if (!parseSshdTimestamp(line, year, date, time, timestamp)) {
        return lineBad;
    }

    size_t position = markerPosition + markerLength;
    static const string invalidUserPrefix = "invalid user ";
    if (line.compare(position, invalidUserPrefix.size(), invalidUserPrefix) == 0) {
        position += invalidUserPrefix.size();
    }

    const size_t userEnd = line.find(' ', position);
    if (userEnd == string::npos || userEnd == position ||
        userEnd - position > 64 ||
        line.compare(userEnd + 1, 5, "from ") != 0) {
        return lineBad;
    }

    const size_t ipStart = userEnd + 6;
    const size_t ipEnd = line.find(' ', ipStart);
    if (ipEnd == string::npos ||
        !validIpToken(line.substr(ipStart, ipEnd - ipStart))) {
        return lineBad;
    }

    event.date = date;
    event.time = time;
    event.timestamp = timestamp;
    event.status = status;
    event.user = line.substr(position, userEnd - position);
    event.ip = line.substr(ipStart, ipEnd - ipStart);
    return lineEvent;
}

bool loadLog(const string& path, int year, vector<LoginEvent>& events,
             size_t& badLines, size_t& ignoredLines) {
    events.clear();
    badLines = 0;
    ignoredLines = 0;
    ifstream file(path, ios::binary);
    if (!file) {
        return false;
    }

    string line;
    bool tooLong = false;
    while (readBoundedLine(file, line, tooLong)) {
        if (tooLong) {
            ++badLines;
            continue;
        }
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            ++ignoredLines;
            continue;
        }

        LoginEvent event;
        if (line.find("sshd[") != string::npos) {
            const LineResult result = parseSshdLine(line, year, event);
            if (result == lineEvent) {
                events.push_back(event);
            } else if (result == lineIgnored) {
                ++ignoredLines;
            } else {
                ++badLines;
            }
        } else if (parseLine(line, event)) {
            events.push_back(event);
        } else {
            ++badLines;
        }
    }
    if (file.bad()) {
        return false;
    }

    stable_sort(events.begin(), events.end(),
                [](const LoginEvent& left, const LoginEvent& right) {
                    return left.timestamp < right.timestamp;
                });
    return true;
}
