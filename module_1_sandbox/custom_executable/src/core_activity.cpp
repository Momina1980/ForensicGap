
#include "core_activity.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>

namespace fs = std::filesystem;

static std::string absolutePath(const fs::path& path)
{
    return fs::absolute(path)
        .lexically_normal().string();
}

void runCoreActivities(Logger& logger)
{
    std::cout << "\n[MODULE] Core forensic activities\n";

    const fs::path workspace = "FG_ArtifactVault";

    std::error_code ec;

    // F03: Directory creation

    bool created = fs::create_directory(workspace, ec);

    logger.log(
        "F03", "filesystem",
        "directory_created",
        workspace.string(),
        created && !ec,
        ec ? ec.message() : "Dedicated test directory",
        "", "",
        ec ? ec.value() : -1
    );

    if (!created || ec)
        throw std::runtime_error(
            "Test directory creation failed."
        );

    // F04: Synthetic file creation

    const fs::path original =
        workspace / "Operation_BlueTrace.txt";

    {
        std::ofstream file(original);

        file << "ForensicGap synthetic evidence\n";
        file << "Scenario: Operation BlueTrace\n";

        file.close();

        bool success = !file.fail();

        logger.log(
            "F04", "filesystem",
            "file_created",
            original.string(), success,
            "Synthetic BlueTrace document created",
            "", absolutePath(original)
        );

        if (!success)
            throw std::runtime_error(
                "Test file creation failed."
            );
    }

    // F05: File reading

    {
        std::ifstream file(original);

        std::string content;

        bool success =
            static_cast<bool>(
                std::getline(file, content)
            );

        logger.log(
            "F05", "filesystem",
            "file_read",
            original.string(), success,
            success
                ? "First line: " + content
                : "Unable to read test document",
            absolutePath(original)
        );

        if (!success)
            throw std::runtime_error(
                "Test file reading failed."
            );
    }

    // F06: File modification

    {
        std::ofstream file(
            original, std::ios::app
        );

        file << "Controlled modification completed.\n";

        file.close();

        bool success = !file.fail();

        logger.log(
            "F06", "filesystem",
            "file_modified",
            original.string(), success,
            "Synthetic text appended",
            absolutePath(original),
            absolutePath(original)
        );

        if (!success)
            throw std::runtime_error(
                "Test file modification failed."
            );
    }

    // F07: File copying

    const fs::path replica =
        workspace / "BlueTrace_Replica.txt";

    ec.clear();

    bool copied = fs::copy_file(
        original,
        replica,
        fs::copy_options::none,
        ec
    );

    logger.log(
        "F07", "filesystem",
        "file_copied",
        replica.string(),
        copied && !ec,
        ec ? ec.message()
           : "Synthetic document copied",
        absolutePath(original),
        absolutePath(replica),
        ec ? ec.value() : -1
    );

    if (!copied || ec)
        throw std::runtime_error(
            "Test file copying failed."
        );

    // F08: File renaming

    const fs::path archived =
        workspace / "BlueTrace_Archived.txt";

    ec.clear();

    fs::rename(replica, archived, ec);

    logger.log(
        "F08", "filesystem",
        "file_renamed",
        archived.string(),
        !ec,
        ec ? ec.message()
           : "Replica renamed to archived document",
        absolutePath(replica),
        absolutePath(archived),
        ec ? ec.value() : -1
    );

    if (ec)
        throw std::runtime_error(
            "Test file renaming failed."
        );

    // F09: Application-created temporary file

    const fs::path temporary =
        workspace / "FG_TemporaryTrace.txt";

    {
        std::ofstream file(temporary);

        file << "Disposable synthetic test data.";

        file.close();

        bool success = !file.fail();

        logger.log(
            "F09", "filesystem",
            "temporary_test_file_created",
            temporary.string(),
            success,
            "Temporary synthetic laboratory file",
            "", absolutePath(temporary)
        );

        if (!success)
            throw std::runtime_error(
                "Temporary file creation failed."
            );
    }

    ec.clear();

    bool removed = fs::remove(temporary, ec);

    logger.log(
        "F09", "filesystem",
        "temporary_file_deleted",
        temporary.string(),
        removed && !ec,
        ec ? ec.message()
           : "Application-created temporary file removed",
        absolutePath(temporary),
        "",
        ec ? ec.value() : -1
    );

    if (!removed || ec)
        throw std::runtime_error(
            "Temporary file deletion failed."
        );

    std::cout
        << "[SUCCESS] Core filesystem activities completed.\n";
}
