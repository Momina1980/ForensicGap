
#ifndef FORENSICGAP_LOGGER_H
#define FORENSICGAP_LOGGER_H

#include <string>
#include <fstream>
#include <cstdint>

class Logger
{
private:
    std::ofstream logFile;

    std::string runId;
    std::string processPath;

    unsigned long processId = 0;

    std::uint64_t sequence = 0;
    std::uint64_t successfulEvents = 0;
    std::uint64_t failedEvents = 0;

    std::string getTimestamp() const;

    std::string escapeJson(
        const std::string& value
    ) const;

public:
    explicit Logger(const std::string& filename);

    void log(
        const std::string& featureId,
        const std::string& category,
        const std::string& action,
        const std::string& target,
        bool success,
        const std::string& details = "",
        const std::string& sourcePath = "",
        const std::string& destinationPath = "",
        long errorCode = -1
    );

    void writeSummary(
        const std::string& profile,
        const std::string& version
    );

    ~Logger();
};

#endif
