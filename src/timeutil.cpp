#include "detector.h"

#include <iomanip>
#include <sstream>

namespace {
long long daysFromCivil(int year, unsigned month, unsigned day) {
    year -= month <= 2;
    const int era = (year >= 0 ? year : year - 399) / 400;
    const unsigned yearOfEra = static_cast<unsigned>(year - era * 400);
    const unsigned adjustedMonth = month > 2 ? month - 3 : month + 9;
    const unsigned dayOfYear = (153 * adjustedMonth + 2) / 5 + day - 1;
    const unsigned dayOfEra =
        yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear;
    return static_cast<long long>(era) * 146097 +
           static_cast<long long>(dayOfEra) - 719468;
}

bool validDate(int year, int month, int day) {
    if (year < 1970 || year > 9999 || month < 1 || month > 12 || day < 1) {
        return false;
    }

    static const int daysInMonth[] = {
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };
    int maximumDay = daysInMonth[month - 1];
    if (month == 2 && isLeapYear(year)) {
        maximumDay = 29;
    }
    return day <= maximumDay;
}
}

bool isLeapYear(int year) {
    return year % 400 == 0 || (year % 4 == 0 && year % 100 != 0);
}

int monthFromName(const string& name) {
    static const char* months[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    for (int i = 0; i < 12; ++i) {
        if (name == months[i]) {
            return i + 1;
        }
    }
    return -1;
}

long long toTimestamp(int year, int month, int day,
                      int hour, int minute, int second) {
    if (!validDate(year, month, day) || hour < 0 || hour > 23 ||
        minute < 0 || minute > 59 || second < 0 || second > 59) {
        return -1;
    }

    return daysFromCivil(year, static_cast<unsigned>(month),
                         static_cast<unsigned>(day)) * 86400LL +
           hour * 3600LL + minute * 60LL + second;
}

string formatTimestamp(long long timestamp) {
    if (timestamp < 0) {
        return "Invalid timestamp";
    }

    long long days = timestamp / 86400;
    int secondsOfDay = static_cast<int>(timestamp % 86400);
    long long shiftedDays = days + 719468;
    long long era = (shiftedDays >= 0 ? shiftedDays : shiftedDays - 146096) / 146097;
    unsigned dayOfEra = static_cast<unsigned>(shiftedDays - era * 146097);
    unsigned yearOfEra =
        (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 -
         dayOfEra / 146096) / 365;
    long long year = static_cast<long long>(yearOfEra) + era * 400;
    unsigned dayOfYear =
        dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
    unsigned monthPart = (5 * dayOfYear + 2) / 153;
    unsigned day = dayOfYear - (153 * monthPart + 2) / 5 + 1;
    unsigned month = monthPart < 10 ? monthPart + 3 : monthPart - 9;
    year += month <= 2;

    int hour = secondsOfDay / 3600;
    int minute = (secondsOfDay % 3600) / 60;
    int second = secondsOfDay % 60;

    ostringstream output;
    output << setfill('0') << setw(4) << year << '-'
           << setw(2) << month << '-' << setw(2) << day << ' '
           << setw(2) << hour << ':' << setw(2) << minute << ':'
           << setw(2) << second;
    return output.str();
}
