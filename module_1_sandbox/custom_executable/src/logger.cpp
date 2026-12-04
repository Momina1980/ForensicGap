
#include "logger.h"

#include <windows.h>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <filesystem>
#include <vector>
#include <system_error>

namespace fs = std::filesystem;

Logger::Logger(const std::string& filename)
{
    runId = fs::current_path().filename().string();

    processId = GetCurrentProcessId();

    std::vector<char> executablePath(32768);

    DWORD length = GetModuleFileNameA(
        nullptr,
        executablePath.data(),
        static_cast<DWORD>(executablePath.size())
    );

    if (length > 0 && length < executablePath.size())
    {
        processPath.assign(
            executablePath.data(), length
        );
    }

    logFile.open(filename, std::ios::out);

    if (!logFile.is_open())
    {
        throw std::runtime_error(
            "Unable to open ground-truth log."
        );
    }
}

std::string Logger::getTimestamp() const
{
    using namespace std::chrono;

    const auto now = system_clock::now();

    const auto secondsPart =
        time_point_cast<seconds>(now);

    const auto millisecondsPart =
        duration_cast<milliseconds>(
            now - secondsPart
        ).count();

    const std::time_t time =
        system_clock::to_time_t(secondsPart);

    std::tm utc{};
    gmtime_s(&utc, &time);

    std::ostringstream output;

    output << std::put_time(
        &utc, "%Y-%m-%dT%H:%M:%S"
    );

    output << "."
           << std::setfill('0')
           << std::setw(3)
           << millisecondsPart
           << "Z";

    return output.str();
}

std::string Logger::escapeJson(
    const std::string& value) const
{
    std::ostringstream output;

    for (unsigned char character : value)
    {
        switch (character)
        {
            case '\\':
                output << "\\\\";
                break;

            case '"':
                output << "\\\"";
                break;

            case '\n':
                output << "\\n";
                break;

            case '\r':
                output << "\\r";
                break;

            case '\t':
                output << "\\t";
                break;

            default:

                if (character < 0x20)
                {
                    output << "\\u"
                           << std::hex
                           << std::setw(4)
                           << std::setfill('0')
                           << static_cast<int>(character)
                           << std::dec;
                }
                else
                {
                    output << character;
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
    bool success,
    const std::string& details,
    const std::string& sourcePath,
    const std::string& destinationPath,
    long errorCode)
{
    const std::string timestamp = getTimestamp();

    ++sequence;

    if (success)
        ++successfulEvents;
    else
        ++failedEvents;

    const std::string eventId =
        runId + "_EVT_" + std::to_string(sequence);

    std::string artifactPath;
    std::string artifactName;
    std::string registryKey;

    std::uintmax_t fileSize = 0;
    bool fileSizeAvailable = false;

    if (category == "filesystem" ||
        category == "integrity" ||
        category == "ai_simulation")
    {
        std::error_code ec;

        fs::path path = fs::absolute(
            fs::path(target), ec
        );

        if (!ec)
        {
            path = path.lexically_normal();

            artifactPath = path.string();

            artifactName =
                path.filename().string();

            if (fs::is_regular_file(path, ec) && !ec)
            {
                fileSize = fs::file_size(path, ec);

                fileSizeAvailable = !ec;
            }
        }
    }

    if (category == "registry" &&
        featureId == "F10")
    {
        registryKey = target;
    }

    auto writeOptionalString =
        [&](const std::string& key,
            const std::string& value)
    {
        logFile
            << "\"" << key << "\":";

        if (value.empty())
        {
            logFile << "null,";
        }
        else
        {
            logFile
                << "\""
                << escapeJson(value)
                << "\",";
        }
    };

    logFile
        << "{"

        << "\"schema_version\":\"2.0\","

        << "\"event_id\":\""
        << escapeJson(eventId) << "\","

        << "\"run_id\":\""
        << escapeJson(runId) << "\","

        << "\"sequence\":" << sequence << ","

        << "\"timestamp_utc\":\""
        << timestamp << "\","

        << "\"process_name\":\"ForensicGap_Test.exe\","

        << "\"process_id\":" << processId << ",";

    writeOptionalString(
        "process_path", processPath
    );

    logFile

        << "\"evidence_source\":"
        << "\"application_ground_truth\","

        << "\"feature_id\":\""
        << escapeJson(featureId) << "\","

        << "\"category\":\""
        << escapeJson(category) << "\","

        << "\"action\":\""
        << escapeJson(action) << "\","

        << "\"target\":\""
        << escapeJson(target) << "\",";

    writeOptionalString(
        "artifact_name", artifactName
    );

    writeOptionalString(
        "artifact_path", artifactPath
    );

    writeOptionalString(
        "source_path", sourcePath
    );

    writeOptionalString(
        "destination_path", destinationPath
    );

    writeOptionalString(
        "registry_key", registryKey
    );

    writeOptionalString(
        "details", details
    );

    logFile << "\"file_size_bytes\":";

    if (fileSizeAvailable)
        logFile << fileSize << ",";
    else
        logFile << "null,";

    logFile << "\"error_code\":";

    if (errorCode >= 0)
        logFile << errorCode << ",";
    else
        logFile << "null,";

    logFile

        << "\"success\":"
        << (success ? "true" : "false")

        << "}\n";

    logFile.flush();

    if (!logFile)
    {
        throw std::runtime_error(
            "Ground-truth log write failed."
        );
    }
}

void Logger::writeSummary(
    const std::string& profile,
    const std::string& version)
{
    std::ofstream summary(
        "Experiment_Summary.json"
    );

    if (!summary)
    {
        throw std::runtime_error(
            "Unable to create experiment summary."
        );
    }

    summary
        << "{\n"

        << "  \"schema_version\": \"2.0\",\n"

        << "  \"run_id\": \""
        << escapeJson(runId) << "\",\n"

        << "  \"version\": \""
        << escapeJson(version) << "\",\n"

        << "  \"profile\": \""
        << escapeJson(profile) << "\",\n"

        << "  \"process_id\": "
        << processId << ",\n"

        << "  \"total_events\": "
        << sequence << ",\n"

        << "  \"successful_events\": "
        << successfulEvents << ",\n"

        << "  \"failed_events\": "
        << failedEvents << ",\n"

        << "  \"all_recorded_events_successful\": "
        << (failedEvents == 0 ? "true" : "false")
        << ",\n"

        << "  \"summary_timestamp_utc\": \""
        << getTimestamp() << "\"\n"

        << "}\n";

    summary.close();

    if (summary.fail())
    {
        throw std::runtime_error(
            "Experiment summary write failed."
        );
    }
}

Logger::~Logger()
{
    if (logFile.is_open())
    {
        logFile.close();
    }
}
