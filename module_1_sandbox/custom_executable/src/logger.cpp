
#include "logger.h"
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <stdexcept>

Logger::Logger(const std::string& filename)
{
    logFile.open(filename, std::ios::out);

    if (!logFile.is_open())
    {
        throw std::runtime_error("Unable to open log file.");
    }
}

std::string Logger::getTimestamp() const
{
    auto now = std::chrono::system_clock::now();
    auto time = std::chrono::system_clock::to_time_t(now);

    std::tm utc{};
    gmtime_s(&utc, &time);

    std::ostringstream output;
    output << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");

    return output.str();
}

std::string Logger::escapeJson(const std::string& value) const
{
    std::ostringstream output;

    for (unsigned char c : value)
    {
        switch (c)
        {
            case '\\': output << "\\\\"; break;
            case '"':  output << "\\\""; break;
            case '\n': output << "\\n";  break;
            case '\r': output << "\\r";  break;
            case '\t': output << "\\t";  break;

            default:
                if (c < 0x20)
                {
                    output << "\\u"
                           << std::hex
                           << std::setw(4)
                           << std::setfill('0')
                           << static_cast<int>(c);
                }
                else
                {
                    output << static_cast<char>(c);
                }
        }
    }

    return output.str();
}

void Logger::log(
    const std::string& featureId,
    const std::string& category,
    const std::string& action,
    const std::string& target,
    bool success)
{
    logFile
        << "{"
        << "\"timestamp_utc\":\"" << getTimestamp() << "\","
        << "\"feature_id\":\"" << escapeJson(featureId) << "\","
        << "\"category\":\"" << escapeJson(category) << "\","
        << "\"action\":\"" << escapeJson(action) << "\","
        << "\"target\":\"" << escapeJson(target) << "\","
        << "\"success\":" << (success ? "true" : "false")
        << "}\n";

    logFile.flush();

    if (!logFile)
    {
        throw std::runtime_error("Unable to write log record.");
    }
}

Logger::~Logger()
{
    if (logFile.is_open())
    {
        logFile.close();
    }
}
