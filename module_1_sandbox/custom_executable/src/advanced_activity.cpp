
#include "advanced_activity.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <stdexcept>
#include <chrono>
#include <thread>
#include <vector>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace fs = std::filesystem;

static void createArtifact(
    Logger& logger,
    const std::string& feature,
    const std::string& category,
    const std::string& action,
    const fs::path& path,
    const std::string& content)
{
    std::ofstream file(path, std::ios::binary);

    file << content;
    file.close();

    bool success = !file.fail();

    logger.log(
        feature, category, action,
        path.string(), success
    );

    if (!success)
        throw std::runtime_error(
            "Artifact creation failed: " + path.string()
        );
}

static std::string utcTimestamp()
{
    const auto now = std::chrono::system_clock::now();

    const std::time_t time =
        std::chrono::system_clock::to_time_t(now);

    std::tm utc{};
    gmtime_s(&utc, &time);

    std::ostringstream output;

    output << std::put_time(
        &utc, "%Y-%m-%dT%H:%M:%SZ"
    );

    return output.str();
}

void runAdvancedActivities(
    Logger& logger,
    bool enableAI)
{
    std::cout << "\n[MODULE] Advanced forensic activities\n";

    const fs::path workspace =
        "FG_ArtifactVault/Advanced_Evidence";

    fs::create_directories(workspace);

    const std::string runId =
        fs::current_path().filename().string();

    // F18: Synthetic document

    createArtifact(
        logger,
        "F18",
        "filesystem",
        "synthetic_document_created",
        workspace / "Project_Nebula_Report.txt",
        "FORENSICGAP SYNTHETIC DOCUMENT\n"
        "Project: Nebula\n"
        "Classification: Harmless laboratory data\n"
        "Purpose: Forensic artifact correlation\n"
    );

    // F19: Synthetic memory buffer

    const std::string marker =
        "FG_NEBULA_MEMORY_MARKER_2026_" + runId;

    std::vector<char> memoryBuffer(
        marker.begin(), marker.end()
    );

    logger.log(
        "F19", "memory",
        "synthetic_memory_buffer_initialized",
        marker, !memoryBuffer.empty()
    );

    // F21: Integrity comparison files

    createArtifact(
        logger,
        "F21",
        "integrity",
        "baseline_document_created",
        workspace / "Integrity_Before.txt",
        "ForensicGap document version 1\n"
    );

    createArtifact(
        logger,
        "F21",
        "integrity",
        "comparison_document_created",
        workspace / "Integrity_After.txt",
        "ForensicGap document version 2\n"
        "Controlled content change\n"
    );

    logger.log(
        "F23", "timeline",
        "document_stage_completed",
        workspace.string(), true
    );

    // F24 and F25: Comprehensive profile only

    if (enableAI)
    {
        std::cout << "[MODULE] Simulated AI provenance\n";

        const std::string requestId =
            "NEBULA_AI_" + runId;

        std::ostringstream trace;

        trace
            << "{\n"
            << "  \"simulation\": true,\n"
            << "  \"run_id\": \"" << runId << "\",\n"
            << "  \"request_id\": \"" << requestId << "\",\n"
            << "  \"timestamp_utc\": \"" << utcTimestamp() << "\",\n"
            << "  \"model\": \"ForensicGap-MockAI\",\n"
            << "  \"model_version\": \"1.0\",\n"
            << "  \"transport\": \"local_file_simulation\",\n"
            << "  \"prompt\": \"Summarize a synthetic laboratory document.\",\n"
            << "  \"response\": \"The Nebula document contains synthetic forensic test data.\",\n"
            << "  \"selected_action\": \"generate_summary\",\n"
            << "  \"response_source\": \"predefined_test_response\",\n"
            << "  \"external_api_called\": false\n"
            << "}\n";

        createArtifact(
            logger,
            "F24",
            "ai_simulation",
            "synthetic_prompt_response_record_created",
            workspace / "AI_Prompt_Trace.json",
            trace.str()
        );

        std::ostringstream generated;

        generated
            << "FORENSICGAP SIMULATED AI OUTPUT\n\n"
            << "Run ID: " << runId << "\n"
            << "Request ID: " << requestId << "\n"
            << "Timestamp UTC: " << utcTimestamp() << "\n"
            << "Model: ForensicGap-MockAI\n"
            << "Selected action: Generate summary\n"
            << "Source: Project_Nebula_Report.txt\n"
            << "Decision source: Predefined test response\n\n"
            << "Summary:\n"
            << "The Nebula document contains synthetic "
            << "forensic test data.\n\n"
            << "This document is a controlled simulation.\n"
            << "No external AI model was contacted.\n";

        createArtifact(
            logger,
            "F25",
            "ai_simulation",
            "synthetic_ai_document_created",
            workspace / "AI_Generated_Analysis.txt",
            generated.str()
        );

        std::ostringstream decision;

        decision
            << "FORENSICGAP DECISION PROVENANCE\n"
            << "Run ID: " << runId << "\n"
            << "Request ID: " << requestId << "\n"
            << "Input: Project_Nebula_Report.txt\n"
            << "Selected action: generate_summary\n"
            << "Output: AI_Generated_Analysis.txt\n"
            << "Decision mechanism: predefined simulation\n";

        createArtifact(
            logger,
            "F25",
            "ai_simulation",
            "decision_provenance_record_created",
            workspace / "AI_Decision_Provenance.txt",
            decision.str()
        );
    }

    // Fixed memory observation period

    logger.log(
        "F19", "memory",
        "memory_observation_period_started",
        marker, true
    );

    std::cout << "[INFO] Memory observation: 30 seconds.\n";

    std::this_thread::sleep_for(
        std::chrono::seconds(30)
    );

    const std::string observed(
        memoryBuffer.begin(),
        memoryBuffer.end()
    );

    logger.log(
        "F19", "memory",
        "synthetic_memory_buffer_verified",
        observed, observed == marker
    );

    if (observed != marker)
        throw std::runtime_error(
            "Memory verification failed."
        );

    logger.log(
        "F23", "timeline",
        "advanced_activity_stage_completed",
        workspace.string(), true
    );

    std::cout << "[SUCCESS] Advanced module completed.\n";
}
