
#include <iostream>
#include <exception>
#include "logger.h"

int main()
{
    std::cout << "========================================\n";
    std::cout << "     ForensicGap Behavior Emulator\n";
    std::cout << "            Version 1.0.0\n";
    std::cout << "========================================\n\n";

    try
    {
        Logger logger("ground_truth.jsonl");

        logger.log(
            "F15",
            "logging",
            "logger_initialized",
            "ground_truth.jsonl",
            true
        );

        std::cout << "[SUCCESS] Logger initialized.\n";

        logger.log(
            "F01",
            "process",
            "application_started",
            "ForensicGap_Test.exe",
            true
        );

        std::cout << "[SUCCESS] Application activity recorded.\n";

        logger.log(
            "F15",
            "logging",
            "test_completed",
            "Logger test",
            true
        );

        std::cout << "[SUCCESS] Ground-truth log generated.\n";
    }
    catch (const std::exception& error)
    {
        std::cerr << "[ERROR] " << error.what() << "\n";
        return 1;
    }

    return 0;
}
