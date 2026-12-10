#include <array>
#include <fstream>
#include <iostream>
#include <random>
#include <string>

namespace {
const unsigned int randomSeed = 0xC0FFEEu;
const int maximumGeneratedLines = 1000000;

void printUsage() {
    std::cerr << "Usage: generateLog --count N <output-file>\n"
                 "       generateLog --evil <output-file>\n"
                 "       generateLog --random-bytes <output-file>\n";
}

bool parseCount(const std::string& text, int& count) {
    if (text.empty()) {
        return false;
    }
    int value = 0;
    for (char character : text) {
        if (character < '0' || character > '9') {
            return false;
        }
        const int digit = character - '0';
        if (value > (maximumGeneratedLines - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    if (value < 1 || value > maximumGeneratedLines) {
        return false;
    }
    count = value;
    return true;
}

bool generateCount(const std::string& path, int count) {
    std::ofstream output(path, std::ios::binary);
    if (!output) {
        std::cerr << "Error: could not open output file '" << path << "'.\n";
        return false;
    }

    std::mt19937 generator(randomSeed);
    std::uniform_int_distribution<int> status(0, 3);
    std::uniform_int_distribution<int> user(0, 99);
    std::uniform_int_distribution<int> address(1, 10);
    std::uniform_int_distribution<int> secondOfDay(0, 86399);
    for (int i = 0; i < count; ++i) {
        const int second = secondOfDay(generator);
        const int hour = second / 3600;
        const int minute = (second % 3600) / 60;
        const int seconds = second % 60;
        const bool failed = status(generator) != 0;
        output << "2026-12-07 ";
        if (hour < 10) output << '0';
        output << hour << ':';
        if (minute < 10) output << '0';
        output << minute << ':';
        if (seconds < 10) output << '0';
        output << seconds << (failed ? " FAILED " : " SUCCESS ")
               << "user_" << user(generator)
               << " 192.0.2." << address(generator) << '\n';
    }
    if (!output) {
        std::cerr << "Error: failed while writing output file '" << path << "'.\n";
        return false;
    }
    return true;
}

bool generateEvil(const std::string& path) {
    std::ofstream output(path, std::ios::binary);
    if (!output) {
        std::cerr << "Error: could not open output file '" << path << "'.\n";
        return false;
    }

    const std::string user = std::string("evil") + '\x01' + "<b>x</b>";
    for (int i = 0; i < 5; ++i) {
        const int second = i * 10;
        output << "2026-12-07 10:00:";
        if (second < 10) output << '0';
        output << second << " FAILED " << user << " 192.0.2.77\n";
    }
    if (!output) {
        std::cerr << "Error: failed while writing output file '" << path << "'.\n";
        return false;
    }
    return true;
}

bool generateRandomBytes(const std::string& path) {
    std::ofstream output(path, std::ios::binary);
    if (!output) {
        std::cerr << "Error: could not open output file '" << path << "'.\n";
        return false;
    }

    std::mt19937 generator(randomSeed);
    std::uniform_int_distribution<int> byte(0, 255);
    for (int line = 0; line < 1000; ++line) {
        for (int i = 0; i < 128; ++i) {
            int value = byte(generator);
            while (value == '\n' || value == '\r') {
                value = byte(generator);
            }
            output.put(static_cast<char>(value));
        }
        output.put('\n');
    }
    if (!output) {
        std::cerr << "Error: failed while writing output file '" << path << "'.\n";
        return false;
    }
    return true;
}
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        printUsage();
        return 1;
    }

    const std::string mode = argv[1];
    if (mode == "--count") {
        if (argc != 4) {
            printUsage();
            return 1;
        }
        int count = 0;
        if (!parseCount(argv[2], count)) {
            std::cerr << "Error: count must be a whole number from 1 to "
                      << maximumGeneratedLines << ".\n";
            return 1;
        }
        return generateCount(argv[3], count) ? 0 : 1;
    }
    if (argc != 3) {
        printUsage();
        return 1;
    }
    if (mode == "--evil") {
        return generateEvil(argv[2]) ? 0 : 1;
    }
    if (mode == "--random-bytes") {
        return generateRandomBytes(argv[2]) ? 0 : 1;
    }
    printUsage();
    return 1;
}
