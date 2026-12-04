
#include "registry_activity.h"

#include <windows.h>
#include <iostream>
#include <string>
#include <filesystem>
#include <stdexcept>

void runRegistryActivities(Logger& logger)
{
    std::cout << "\n[MODULE] Registry forensic activities\n";

    const std::string runId =
        std::filesystem::current_path()
        .filename().string();

    const std::string path =
        "Software\\ForensicGap\\BlueTrace\\" + runId;

    const std::string fullPath = "HKCU\\" + path;

    HKEY key = nullptr;

    DWORD disposition = 0;

    LONG result = RegCreateKeyExA(
        HKEY_CURRENT_USER,
        path.c_str(),
        0,
        nullptr,
        REG_OPTION_NON_VOLATILE,
        KEY_READ | KEY_WRITE,
        nullptr,
        &key,
        &disposition
    );

    logger.log(
        "F10", "registry",
        disposition == REG_CREATED_NEW_KEY
            ? "test_key_created"
            : "test_key_opened",
        fullPath,
        result == ERROR_SUCCESS,
        "Dedicated experiment registry key",
        "", "", result
    );

    if (result != ERROR_SUCCESS)
        throw std::runtime_error(
            "Registry initialization failed."
        );

    auto writeValue =
        [&](const std::string& name,
            const std::string& value,
            const std::string& feature,
            const std::string& action,
            const std::string& description)
    {
        LONG status = RegSetValueExA(
            key,
            name.c_str(),
            0,
            REG_SZ,
            reinterpret_cast<const BYTE*>(
                value.c_str()
            ),
            static_cast<DWORD>(value.size() + 1)
        );

        logger.log(
            feature,
            "registry",
            action,
            fullPath + "\\" + name,
            status == ERROR_SUCCESS,
            "Key: " + fullPath +
            "; Value name: " + name +
            "; Type: REG_SZ" +
            "; Data: " + value +
            "; " + description,
            "", "", status
        );

        return status == ERROR_SUCCESS;
    };

    bool initial = writeValue(
        "ExperimentStatus",
        "Initialized",
        "F11",
        "test_value_written",
        "Initial synthetic experiment status"
    );

    bool updated = writeValue(
        "ExperimentStatus",
        "BlueTrace_Completed",
        "F11",
        "test_value_modified",
        "Expected previous data: Initialized"
    );

    bool temporary = writeValue(
        "TemporaryMarker",
        "Nebula_Synthetic_Data",
        "F12",
        "temporary_test_value_written",
        "Temporary synthetic marker"
    );

    bool removed = false;

    if (temporary)
    {
        result = RegDeleteValueA(
            key, "TemporaryMarker"
        );

        removed = result == ERROR_SUCCESS;

        logger.log(
            "F12",
            "registry",
            "temporary_test_value_deleted",
            fullPath + "\\TemporaryMarker",
            removed,
            "Key: " + fullPath +
            "; Value name: TemporaryMarker" +
            "; Expected previous data: Nebula_Synthetic_Data",
            "", "", result
        );
    }

    RegCloseKey(key);

    if (!(initial && updated &&
          temporary && removed))
    {
        throw std::runtime_error(
            "Registry experiment failed."
        );
    }

    std::cout
        << "[SUCCESS] Registry module completed.\n";
}
