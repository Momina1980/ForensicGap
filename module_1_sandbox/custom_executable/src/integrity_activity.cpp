
#include "integrity_activity.h"

#include <windows.h>
#include <bcrypt.h>
#include <zlib.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <string>
#include <stdexcept>
#include <iterator>

namespace fs = std::filesystem;

static std::string calculateSHA256(const fs::path& path)
{
    std::ifstream file(path, std::ios::binary);

    if (!file)
        throw std::runtime_error("Cannot open test file.");

    std::vector<unsigned char> data(
        (std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>()
    );

    BCRYPT_ALG_HANDLE algorithm = nullptr;

    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_SHA256_ALGORITHM,
        nullptr,
        0
    );

    if (status != 0)
        throw std::runtime_error(
            "SHA-256 initialization failed."
        );

    std::vector<unsigned char> digest(32);

    status = BCryptHash(
        algorithm,
        nullptr,
        0,
        data.data(),
        static_cast<ULONG>(data.size()),
        digest.data(),
        static_cast<ULONG>(digest.size())
    );

    BCryptCloseAlgorithmProvider(algorithm, 0);

    if (status != 0)
        throw std::runtime_error(
            "SHA-256 calculation failed."
        );

    std::ostringstream output;

    for (unsigned char byte : digest)
    {
        output << std::hex
               << std::setfill('0')
               << std::setw(2)
               << static_cast<int>(byte);
    }

    return output.str();
}

static bool compressSyntheticDocument(
    const fs::path& source,
    const fs::path& destination)
{
    std::ifstream input(source, std::ios::binary);

    if (!input)
        return false;

    gzFile archive = gzopen(
        destination.string().c_str(), "wb"
    );

    if (!archive)
        return false;

    char buffer[4096];
    bool success = true;

    while (input.read(buffer, sizeof(buffer))
           || input.gcount() > 0)
    {
        unsigned int count =
            static_cast<unsigned int>(input.gcount());

        if (gzwrite(archive, buffer, count)
            != static_cast<int>(count))
        {
            success = false;
            break;
        }
    }

    if (input.bad())
        success = false;

    int closeResult = gzclose(archive);

    return success && closeResult == Z_OK;
}

void runIntegrityActivities(Logger& logger)
{
    std::cout << "\n[MODULE] Archive and integrity activities\n";

    const fs::path workspace =
        "FG_ArtifactVault/Advanced_Evidence";

    const fs::path document =
        workspace / "Project_Nebula_Report.txt";

    const fs::path archive =
        workspace / "Nebula_Evidence_Archive.txt.gz";

    // F18: Compress the synthetic document.

    bool compressed =
        compressSyntheticDocument(document, archive);

    logger.log(
        "F18",
        "filesystem",
        "synthetic_document_compressed",
        archive.string(),
        compressed
    );

    if (!compressed)
        throw std::runtime_error("Compression failed.");

    std::cout << "[SUCCESS] Synthetic archive created.\n";

    // F21: Calculate actual SHA-256 hashes.

    const fs::path before =
        workspace / "Integrity_Before.txt";

    const fs::path after =
        workspace / "Integrity_After.txt";

    std::string beforeHash = calculateSHA256(before);
    std::string afterHash = calculateSHA256(after);
    std::string archiveHash = calculateSHA256(archive);

    bool changed = beforeHash != afterHash;

    const fs::path manifest =
        workspace / "Integrity_Manifest.txt";

    std::ofstream report(manifest);

    report << "FORENSICGAP INTEGRITY REPORT\n\n";

    report << "Before file: "
           << before.filename().string() << "\n";

    report << "Before SHA256: "
           << beforeHash << "\n\n";

    report << "After file: "
           << after.filename().string() << "\n";

    report << "After SHA256: "
           << afterHash << "\n\n";

    report << "Archive SHA256: "
           << archiveHash << "\n\n";

    report << "Content changed: "
           << (changed ? "True" : "False") << "\n";

    report.close();

    logger.log(
        "F21",
        "integrity",
        "sha256_baseline_calculated",
        before.string(),
        !beforeHash.empty()
    );

    logger.log(
        "F21",
        "integrity",
        "sha256_comparison_calculated",
        after.string(),
        !afterHash.empty()
    );

    logger.log(
        "F21",
        "integrity",
        "integrity_manifest_created",
        manifest.string(),
        !report.fail()
    );

    if (report.fail() || !changed)
        throw std::runtime_error("Integrity test failed.");

    std::cout << "[INFO] Before SHA256: "
              << beforeHash << "\n";

    std::cout << "[INFO] After SHA256: "
              << afterHash << "\n";

    std::cout << "[INFO] Content changed: "
              << (changed ? "True" : "False") << "\n";

    std::cout << "[SUCCESS] Integrity module completed.\n";
}
