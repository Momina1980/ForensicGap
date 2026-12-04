
#include "process_activity.h"

#include <windows.h>
#include <iostream>
#include <string>
#include <filesystem>
#include <stdexcept>

void runProcessActivities(Logger& logger)
{
    std::cout << "\n[MODULE] Process forensic activities\n";

    char systemDirectory[MAX_PATH]{};

    UINT length = GetSystemDirectoryA(
        systemDirectory, MAX_PATH
    );

    if (length == 0 || length >= MAX_PATH)
    {
        DWORD error = length == 0
            ? GetLastError()
            : ERROR_INSUFFICIENT_BUFFER;

        logger.log(
            "F02", "process",
            "system_directory_lookup_failed",
            "Windows System Directory",
            false,
            "System directory lookup failed",
            "", "", error
        );

        throw std::runtime_error(
            "System directory lookup failed."
        );
    }

    const std::string application =
        (std::filesystem::path(systemDirectory)
        / "calc.exe").string();

    STARTUPINFOA startup{};
    PROCESS_INFORMATION process{};

    startup.cb = sizeof(startup);

    BOOL created = CreateProcessA(
        application.c_str(),
        nullptr,
        nullptr,
        nullptr,
        FALSE,
        0,
        nullptr,
        nullptr,
        &startup,
        &process
    );

    DWORD error =
        created ? ERROR_SUCCESS : GetLastError();

    if (!created)
    {
        logger.log(
            "F02", "process",
            "child_process_creation_failed",
            application,
            false,
            "Harmless Calculator launch failed",
            "", "", error
        );

        throw std::runtime_error(
            "Calculator launch failed."
        );
    }

    const std::string parentId =
        std::to_string(GetCurrentProcessId());

    const std::string childId =
        std::to_string(process.dwProcessId);

    logger.log(
        "F02", "process",
        "child_process_created",
        application,
        true,
        "Child name: calc.exe; Child PID: "
        + childId + "; Parent PID: " + parentId,
        "", "", ERROR_SUCCESS
    );

    logger.log(
        "F02", "process",
        "child_process_id",
        childId,
        true,
        "Child executable: " + application
    );

    logger.log(
        "F02", "process",
        "parent_process_id",
        parentId,
        true,
        "Parent executable: ForensicGap_Test.exe"
    );

    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);

    std::cout << "[SUCCESS] Calculator launched.\n";

    std::cout << "[INFO] Parent PID: "
              << parentId << "\n";

    std::cout << "[INFO] Child PID: "
              << childId << "\n";
}
