#pragma once
#include <string>
using namespace std;

const int maxEvents = 1000;
const int maxAlerts = 100;
const int windowSeconds = 60;
const int bruteForceLimit = 5;
const int sprayingLimit = 4;
const int successFailLimit = 3;
const int bruteForceRisk = 70;
const int sprayingRisk = 60;
const int successFailRisk = 90;

struct LoginEvent {
    string date;
    string time;
    int seconds;
    string status;
    string user;
    string ip;
};

struct Alert {
    string type;
    string who;
    int risk;
    string detail;
};

int timeToSeconds(const string& timeText);
bool parseLine(const string& line, LoginEvent& event);
int loadLog(const string& path, LoginEvent events[], int maxCount, int& badLines);

void addAlert(Alert alerts[], int& alertCount, const string& type,
              const string& who, int risk, const string& detail);
void detectBruteForce(const LoginEvent events[], int count, Alert alerts[], int& alertCount);
void detectSpraying(const LoginEvent events[], int count, Alert alerts[], int& alertCount);
void detectSuccessAfterFailures(const LoginEvent events[], int count, Alert alerts[], int& alertCount);

void sortAlerts(Alert alerts[], int alertCount);
void printReport(int eventCount, int badLines, const Alert alerts[], int alertCount);
