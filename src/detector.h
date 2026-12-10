#pragma once

#include <string>
#include <vector>
#include <cstddef>

using namespace std;

constexpr size_t maxAlerts = 1000;
constexpr size_t maxLineLength = 4096;
constexpr int bruteForceRisk = 70;
constexpr int sprayingRisk = 60;
constexpr int successFailRisk = 90;
constexpr int compromiseRisk = 100;

struct Settings {
    int windowSeconds = 60;
    int bruteForceLimit = 5;
    int sprayingLimit = 4;
    int sprayingWindowSeconds = 600;
    int successFailLimit = 3;
};

struct LoginEvent {
    string date;
    string time;
    long long timestamp = 0;
    string status;
    string user;
    string ip;
};

struct Alert {
    string type;
    string who;
    int risk = 0;
    string detail;
    string severity;
    long long firstTimestamp = 0;
    long long lastTimestamp = 0;
    int count = 0;
    vector<string> relatedIps;
    vector<string> relatedUsers;
};

enum LineResult {
    lineEvent,
    lineIgnored,
    lineBad
};

struct Advice {
    string what;
    string why;
    vector<string> nextSteps;
};

bool isLeapYear(int year);
int monthFromName(const string& name);
long long toTimestamp(int year, int month, int day,
                      int hour, int minute, int second);
string formatTimestamp(long long timestamp);
int timeToSeconds(const string& timeText);

bool parseLine(const string& line, LoginEvent& event);
LineResult parseSshdLine(const string& line, int year, LoginEvent& event);
bool loadLog(const string& path, int year, vector<LoginEvent>& events,
             size_t& badLines, size_t& ignoredLines);

void detectEvents(const vector<LoginEvent>& events, const Settings& settings,
                  vector<Alert>& alerts);
void sortAlerts(vector<Alert>& alerts);
Advice getAdvice(const Alert& alert);
string severityForRisk(int risk);
void printReport(size_t eventCount, size_t badLines, size_t ignoredLines,
                 size_t allowlistedEvents, const vector<Alert>& alerts);

string safeText(const string& text);
string htmlEscape(const string& text);
bool writeHtmlReport(const string& path, const vector<Alert>& alerts,
                     string& error);

bool loadSettings(const string& path, Settings& settings, string& error);
bool loadAllowlist(const string& path, vector<string>& ips, string& error);
size_t filterAllowlistedEvents(vector<LoginEvent>& events,
                               const vector<string>& ips);
bool writeBlocklist(const string& path, const vector<Alert>& alerts,
                    string& error);
