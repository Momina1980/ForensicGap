
from pathlib import Path
from collections import Counter
import csv

from sandbox_parser.utils.evidence_utils import (
    read_json,
    write_json
)

BASE = Path(__file__).resolve().parent

OUTPUT = BASE / "output"

FEATURES = {
    "F01": "Process execution",
    "F02": "Child process creation",
    "F03": "Directory creation",
    "F04": "File creation",
    "F05": "File reading",
    "F06": "File modification",
    "F07": "File copying",
    "F08": "File renaming",
    "F09": "File deletion",
    "F10": "Registry key creation",
    "F11": "Registry value modification",
    "F12": "Registry value deletion",
    "F13": "Local network communication",
    "F14": "System information collection",
    "F15": "Ground-truth logging",
    "F16": "File origin and MOTW",
    "F17": "PowerShell activity",
    "F18": "Document compression",
    "F19": "Memory-resident data",
    "F20": "Executable identity and signature",
    "F21": "Integrity verification",
    "F22": "Post-execution evidence survival",
    "F23": "Multi-stage activity reconstruction",
    "F24": "Simulated AI API activity",
    "F25": "AI content and decision provenance"
}

SUPPLEMENTARY = {
    "F13", "F16", "F17", "F22"
}


def assess_feature(feature_id, events):

    related = [
        event for event in events
        if feature_id in event["feature_ids"]
    ]

    if feature_id in SUPPLEMENTARY:

        return (
            "outside_current_scope",
            "Requires separate experiment or examination.",
            related
        )

    if feature_id == "F20":

        return (
            "partially_supported",
            "Sample SHA-256 verified through report metadata; "
            "signature status requires separate examination.",
            related
        )

    if feature_id == "F19":

        runtime = any(
            event["details"].get(
                "runtime_marker_found"
            ) is True
            for event in related
        )

        prefix = any(
            event["details"].get(
                "prefix_found"
            ) is True
            for event in related
        )

        if runtime:

            return (
                "runtime_marker_observed",
                "Complete runtime marker recovered.",
                related
            )

        if prefix:

            return (
                "partially_supported",
                "Static marker recovered; complete runtime "
                "marker not recovered from available regions.",
                related
            )

    if not related:

        return (
            "insufficient_evidence",
            "No mapped observation in the collected sources.",
            related
        )

    if feature_id == "F01":

        if any(
            event["category"] == "process"
            and event["process_name"]
            and event["process_name"].lower()
            == "forensicgap_test.exe"
            for event in related
        ):

            return (
                "directly_supported",
                "Executable process observed.",
                related
            )

    if feature_id == "F02":

        if any(
            event["category"] == "process"
            and event["process_name"]
            and event["process_name"].lower() == "calc.exe"
            and event["details"].get(
                "parent_process_name", ""
            ).lower() == "forensicgap_test.exe"
            for event in related
        ):

            return (
                "directly_supported",
                "Calculator and reported parent relationship observed.",
                related
            )

    if feature_id == "F11":

        values = {
            event["details"].get("registry_data")
            for event in related
            if event["category"] == "registry"
            and event["action"] == "write"
            and event["details"].get(
                "value_name", ""
            ).lower() == "experimentstatus"
        }

        if {
            "Initialized",
            "BlueTrace_Completed"
        }.issubset(values):

            return (
                "directly_supported",
                "Both programmed registry values observed.",
                related
            )

    if feature_id == "F12":

        if any(
            event["action"] == "delete_value"
            and event["details"].get(
                "value_name", ""
            ).lower() == "temporarymarker"
            for event in related
        ):

            return (
                "directly_supported",
                "Explicit registry value deletion reported.",
                related
            )

    if feature_id == "F24":

        return (
            "partially_supported",
            "Simulated prompt artifact observed; "
            "no external AI API execution established.",
            related
        )

    if feature_id == "F25":

        return (
            "partially_supported",
            "Simulated AI artifacts observed; "
            "contents and provenance require examination.",
            related
        )

    return (
        "indirectly_supported",
        "Associated artifacts observed; "
        "the complete programmed operation is not "
        "independently established.",
        related
    )


def main():

    document = read_json(
        OUTPUT / "custom_sandbox_evidence.json"
    )

    ground_truth = read_json(
        OUTPUT / "ground_truth_reference.json"
    )

    events = document["events"]

    reference_features = Counter(
        event["feature_id"]
        for event in ground_truth["events"]
    )

    rows = []

    for feature_id, description in FEATURES.items():

        status, reason, related = assess_feature(
            feature_id,
            events
        )

        row = {
            "feature_id": feature_id,
            "description": description,
            "ground_truth_records":
                reference_features.get(feature_id, 0),
            "anyrun_observations": sum(
                e["evidence_source"] == "anyrun"
                for e in related
            ),
            "triage_observations": sum(
                e["evidence_source"] == "triage"
                for e in related
            ),
            "status": status,
            "reason": reason,
            "supporting_event_ids": [
                event["event_id"]
                for event in related
            ]
        }

        rows.append(row)

    counts = Counter(
        row["status"] for row in rows
    )

    summary = {
        "case_id": document["case_id"],
        "assessment_type":
            "preliminary_sandbox_visibility",
        "total_planned_features": len(FEATURES),
        "ground_truth_feature_count":
            len(reference_features),
        "status_counts": dict(counts),
        "limitations": [
            "Feature associations are not automatic confirmations.",
            "Repeated observations may exist.",
            "Ground truth refers to the ANY.RUN run only.",
            "Sandbox runs have different environments.",
            "Missing observations do not establish absence.",
            "Final cross-source verification requires endpoint evidence."
        ],
        "features": rows
    }

    write_json(
        OUTPUT / "custom_visibility_summary.json",
        summary
    )

    csv_path = OUTPUT / "custom_visibility_summary.csv"

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            "Feature ID",
            "Description",
            "Ground Truth Records",
            "ANY.RUN Observations",
            "Triage Observations",
            "Status",
            "Reason",
            "Supporting Event IDs"
        ])

        for row in rows:

            writer.writerow([
                row["feature_id"],
                row["description"],
                row["ground_truth_records"],
                row["anyrun_observations"],
                row["triage_observations"],
                row["status"],
                row["reason"],
                "; ".join(
                    row["supporting_event_ids"]
                )
            ])

    print("=" * 65)
    print("ForensicGap - Feature Visibility Assessment")
    print("=" * 65)

    for row in rows:

        print(
            f"{row['feature_id']} | "
            f"{row['description']} | "
            f"{row['status']}"
        )

    print("\n--- SUMMARY ---")

    for status, count in counts.items():

        print(f"{status}: {count}")

    print("\nTotal features:", len(rows))

    print(
        "Ground-truth feature IDs:",
        len(reference_features)
    )

    print("\nGenerated files:")
    print("custom_visibility_summary.json")
    print("custom_visibility_summary.csv")

    print("=" * 65)


if __name__ == "__main__":
    main()
