
#include <iostream>
#include <filesystem>
#include <chrono>
#include <exception>
#include <stdexcept>
#include <string>
#include <fstream>
#include <windows.h>

#include "logger.h"
#include "core_activity.h"
#include "registry_activity.h"
#include "advanced_activity.h"
#include "process_activity.h"
#include "integrity_activity.h"

namespace fs = std::filesystem;

int main(int argc, char* argv[])
{
    const std::string version = "1.7.0";

    std::string profile = "comprehensive";

    if (argc > 2)
    {
        std::cerr << "[ERROR] Too many arguments.\n";
        return 1;
    }

    if (argc == 2)
        profile = argv[1];

    if (profile != "basic" &&
        profile != "advanced" &&
        profile != "comprehensive")
    {
        std::cerr
            << "Usage: ForensicGap_Test.exe "
            << "[basic|advanced|comprehensive]\n";

        return 1;
    }

    std::cout << "========================================\n";
    std::cout << "     ForensicGap Behavior Emulator\n";
    std::cout << "            Version " << version << "\n";
    std::cout << "========================================\n\n";

    std::cout << "[INFO] Profile: " << profile << "\n";

    try
    {
        const auto stamp =
            std::chrono::system_clock::now()
            .time_since_epoch().count();

        const std::string runId =
            "FG_Run_" + std::to_string(stamp)
            + "_" + std::to_string(GetCurrentProcessId());

        const fs::path runDirectory =
            fs::absolute(
                fs::path("experiments") / runId
            );

        if (!fs::create_directories(runDirectory))
        {
            throw std::runtime_error(
                "Unable to create experiment directory."
            );
        }

        fs::current_path(runDirectory);

        Logger logger("ground_truth.jsonl");

        try
        {
            logger.log(
                "F15", "logging",
                "experiment_initialized",
                runId, true,
                "Profile: " + profile
            );

            std::ofstream config(
                "Experiment_Profile.json"
            );

            config
                << "{\n"
                << "  \"version\": \"" << version << "\",\n"
                << "  \"run_id\": \"" << runId << "\",\n"
                << "  \"profile\": \"" << profile << "\",\n"
                << "  \"advanced_enabled\": "
                << (profile != "basic" ? "true" : "false")
                << ",\n"
                << "  \"ai_simulation_enabled\": "
                << (profile == "comprehensive" ? "true" : "false")
                << "\n}\n";

            config.close();

            logger.log(
                "F15", "filesystem",
                "experiment_profile_recorded",
                "Experiment_Profile.json",
                !config.fail()
            );

            if (config.fail())
            {
                throw std::runtime_error(
                    "Profile metadata creation failed."
                );
            }

            logger.log(
                "F01", "process",
                "application_started",
                "ForensicGap_Test.exe", true
            );

            logger.log(
                "F01", "process",
                "process_id",
                std::to_string(GetCurrentProcessId()),
                true
            );

            SYSTEM_INFO info{};
            GetNativeSystemInfo(&info);

            logger.log(
                "F14", "system",
                "processor_count",
                std::to_string(
                    info.dwNumberOfProcessors
                ),
                true
            );

            logger.log(
                "F14", "system",
                "processor_architecture",
                std::to_string(
                    info.wProcessorArchitecture
                ),
                true
            );

            std::cout
                << "[INFO] Run ID: "
                << runId << "\n";

            runCoreActivities(logger);

            runProcessActivities(logger);

            runRegistryActivities(logger);

            if (profile != "basic")
            {
                bool enableAI =
                    profile == "comprehensive";

                runAdvancedActivities(
                    logger, enableAI
                );

                runIntegrityActivities(logger);
            }

            logger.log(
                "F15", "logging",
                "experiment_completed",
                runId, true
            );
        }
        catch (const std::exception& error)
        {
            logger.log(
                "F15", "logging",
                "experiment_failed",
                runId, false,
                error.what()
            );

            logger.writeSummary(
                profile, version
            );

            throw;
        }

        logger.writeSummary(
            profile, version
        );

        std::cout << "\n[INFO] Experiment finished.\n";

        std::cout
            << "[SUCCESS] Experiment summary generated.\n";

        std::cout
            << "[INFO] Evidence saved in:\n";

        std::cout
            << runDirectory.string() << "\n";
    }
    catch (const std::exception& error)
    {
        std::cerr
            << "[ERROR] "
            << error.what() << "\n";

        return 1;
    }

    return 0;
}
