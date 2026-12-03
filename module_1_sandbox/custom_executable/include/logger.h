
#ifndef FORENSICGAP_LOGGER_H
#define FORENSICGAP_LOGGER_H

#include <string>
#include <fstream>

class Logger
{
private:
    std::ofstream logFile;

    std::string getTimestamp() const;
    std::string escapeJson(const std::string& value) const;

public:
    explicit Logger(const std::string& filename);

    void log(
        const std::string& featureId,
        const std::string& category,
        const std::string& action,
        const std::string& target,
        bool success
    );

    ~Logger();
};

#endif
