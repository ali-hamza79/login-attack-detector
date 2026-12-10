#include "detector.h"

#include <fstream>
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

string colorForSeverity(const string& severity) {
    if (severity == "CRITICAL") {
        return "#7f1d1d";
    }
    if (severity == "HIGH") {
        return "#b91c1c";
    }
    if (severity == "MEDIUM") {
        return "#b45309";
    }
    return "#166534";
}
}

string safeText(const string& text) {
    string result;
    const size_t count = text.size() < 80 ? text.size() : 80;
    result.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const unsigned char character = static_cast<unsigned char>(text[i]);
        result.push_back(character < 32 || character == 127
                             ? '?' : static_cast<char>(character));
    }
    return result;
}

string htmlEscape(const string& text) {
    string result;
    for (char character : text) {
        switch (character) {
        case '&':
            result += "&amp;";
            break;
        case '<':
            result += "&lt;";
            break;
        case '>':
            result += "&gt;";
            break;
        case '"':
            result += "&quot;";
            break;
        case '\'':
            result += "&#39;";
            break;
        default:
            result.push_back(character);
            break;
        }
    }
    return result;
}

bool writeHtmlReport(const string& path, const vector<Alert>& alerts,
                     string& error) {
    ofstream output(path, ios::binary);
    if (!output) {
        error = "could not open HTML report '" + path + "' for writing";
        return false;
    }

    output << "<!doctype html>\n<html lang=\"en\">\n<head>\n"
           << "<meta charset=\"utf-8\">\n"
           << "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
           << "<title>Login Attack Detector Report</title>\n"
           << "<style>body{font-family:system-ui,sans-serif;max-width:900px;"
              "margin:2rem auto;padding:0 1rem;color:#172033}"
              "article{border:1px solid #ccd3df;border-left:8px solid;"
              "border-radius:8px;margin:1rem 0;padding:1rem 1.25rem}"
              "h1,h2{margin-top:0}.label{font-weight:700}"
              "ol{padding-left:1.5rem}</style>\n"
           << "</head>\n<body>\n<h1>Login Attack Detector Report</h1>\n";

    if (alerts.empty()) {
        output << "<p>Nothing suspicious was found.</p>\n";
    }
    for (const Alert& alert : alerts) {
        const Advice advice = getAdvice(alert);
        const string severity = htmlEscape(safeText(alert.severity));
        output << "<article style=\"border-left-color:"
               << colorForSeverity(alert.severity) << "\">\n"
               << "<h2>" << severity << " - "
               << htmlEscape(safeText(alert.type)) << "</h2>\n"
               << "<p><span class=\"label\">Who:</span> "
               << htmlEscape(safeText(alert.who)) << "</p>\n"
               << "<p><span class=\"label\">Count:</span> " << alert.count
               << "</p>\n"
               << "<p><span class=\"label\">First seen:</span> "
               << htmlEscape(safeText(formatTimestamp(alert.firstTimestamp)))
               << "</p>\n"
               << "<p><span class=\"label\">Last seen:</span> "
               << htmlEscape(safeText(formatTimestamp(alert.lastTimestamp)))
               << "</p>\n"
               << "<p><span class=\"label\">Related IPs:</span> "
               << htmlEscape(joinSafe(alert.relatedIps, 5)) << "</p>\n"
               << "<p><span class=\"label\">Related users:</span> "
               << htmlEscape(joinSafe(alert.relatedUsers, 10)) << "</p>\n"
               << "<p><span class=\"label\">What happened:</span> "
               << htmlEscape(safeText(advice.what)) << "</p>\n"
               << "<p><span class=\"label\">Why it matters:</span> "
               << htmlEscape(safeText(advice.why)) << "</p>\n"
               << "<p class=\"label\">Next steps:</p><ol>\n";
        for (const string& step : advice.nextSteps) {
            output << "<li>" << htmlEscape(safeText(step)) << "</li>\n";
        }
        output << "</ol>\n</article>\n";
    }

    output << "<p>These are general first steps, follow your organization's "
              "incident process, and this tool can miss attacks and raise false alarms.</p>\n"
           << "</body>\n</html>\n";
    if (!output) {
        error = "failed while writing HTML report '" + path + "'";
        return false;
    }
    return true;
}
