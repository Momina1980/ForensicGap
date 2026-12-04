
from pathlib import Path
from collections import Counter
import re

from sandbox_parser.utils.evidence_utils import (
    calculate_sha256,
    read_jsonl,
    read_json,
    write_json
)


BASE = (
    Path(__file__).resolve().parents[2]
    / "sandbox_reports"
    / "custom_executable"
)

OUTPUT = (
    Path(__file__).resolve().parents[1]
    / "output"
)

CASE_ID = "FG_CUSTOM_001"

MARKER_PREFIX = "FG_NEBULA_MEMORY_MARKER_2026_"


def find_marker(data, marker):

    matches = []

    for encoding in ["ascii", "utf-16-le"]:

        pattern = marker.encode(encoding)

        start = 0

        while True:

            offset = data.find(pattern, start)

            if offset == -1:
                break

            matches.append({
                "encoding": encoding,
                "file_offset": offset,
                "file_offset_hex": hex(offset)
            })

            start = offset + len(pattern)

    return matches


def parse_memory():

    metadata = read_json(
        OUTPUT / "triage_report_metadata.json"
    )

    run_id = metadata["analysis"].get("run_id")

    if not run_id:
        raise ValueError(
            "Triage run ID unavailable"
        )

    complete_marker = MARKER_PREFIX + run_id

    memory_dir = (
        BASE / "triage_windows10" / "memory"
    )

    dumps = sorted(memory_dir.glob("*.dmp"))

    if not dumps:
        raise ValueError(
            "No memory dumps available"
        )

    events = []

    print("\n--- MEMORY EVIDENCE ---")

    for index, dump in enumerate(dumps, start=1):

        data = dump.read_bytes()

        prefix_matches = find_marker(
            data, MARKER_PREFIX
        )

        runtime_matches = find_marker(
            data, complete_marker
        )

        pid_match = re.match(
            r"(\d+)-", dump.name
        )

        pid = (
            int(pid_match.group(1))
            if pid_match else None
        )

        if runtime_matches:

            status = "runtime_marker_recovered"

        elif prefix_matches:

            status = "static_prefix_only"

        else:

            status = "marker_not_recovered"

        event = {
            "event_id": f"TR-MEM-{index:03d}",

            "analysis_id": "TRIAGE_WIN10_001",

            "evidence_source": "triage",

            "category": "memory",

            "action": "memory_marker_examination",

            "timestamp_utc": None,

            "relative_time_ms": None,

            "process_name": "ForensicGap_Test.exe",

            "process_id": pid,

            "parent_process_id": None,

            "target": dump.name,

            "observation_type": "derived_observation",

            "source_file": (
                "triage_windows10/memory/"
                + dump.name
            ),

            "source_locator": (
                "Byte search within captured memory region"
            ),

            "details": {
                "size_bytes": len(data),

                "sha256": calculate_sha256(dump),

                "run_id": run_id,

                "marker_prefix": MARKER_PREFIX,

                "expected_runtime_marker":
                    complete_marker,

                "prefix_found": bool(prefix_matches),

                "runtime_marker_found":
                    bool(runtime_matches),

                "prefix_matches": prefix_matches,

                "runtime_matches": runtime_matches,

                "examination_status": status,

                "acquisition_scope":
                    "partial_memory_region",

                "limitation": (
                    "Static prefix recovery does not "
                    "establish runtime marker recovery. "
                    "Missing marker bytes do not establish "
                    "absence from the entire process memory."
                )
            },

            "feature_ids": ["F19"]
        }

        events.append(event)

        print(dump.name)

        print(
            "  Static prefix:",
            bool(prefix_matches)
        )

        print(
            "  Runtime marker:",
            bool(runtime_matches)
        )

        print("  Status:", status)

    return events


def parse_ground_truth():

    source = (
        BASE
        / "anyrun_windows10"
        / "artifacts"
        / "ground_truth.jsonl"
    )

    records = read_jsonl(source)

    if not records:
        raise ValueError(
            "Ground-truth file is empty"
        )

    required_fields = {
        "event_id",
        "run_id",
        "feature_id",
        "action",
        "success"
    }

    for index, record in enumerate(records, start=1):

        missing = required_fields - record.keys()

        if missing:

            raise ValueError(
                f"Ground-truth record {index} "
                f"missing fields: {missing}"
            )

        if not isinstance(record["success"], bool):

            raise ValueError(
                f"Invalid success value in record {index}"
            )

    run_ids = sorted({
        record["run_id"]
        for record in records
    })

    if len(run_ids) != 1:

        raise ValueError(
            "Multiple run IDs in ground-truth file"
        )

    event_ids = [
        record["event_id"]
        for record in records
    ]

    if len(set(event_ids)) != len(event_ids):

        raise ValueError(
            "Duplicate ground-truth event IDs"
        )

    successful = sum(
        record["success"] is True
        for record in records
    )

    failed = len(records) - successful

    feature_counts = Counter(
        record["feature_id"]
        for record in records
    )

    reference = {
        "reference_version": "1.0.0",

        "case_id": CASE_ID,

        "analysis_id": "ANYRUN_WIN10_001",

        "reference_type":
            "application_generated_ground_truth",

        "independent_evidence": False,

        "run_id": run_ids[0],

        "source_file": (
            "anyrun_windows10/artifacts/"
            "ground_truth.jsonl"
        ),

        "source_sha256": calculate_sha256(source),

        "summary": {
            "total_events": len(records),

            "successful_events": successful,

            "failed_events": failed,

            "feature_counts": dict(feature_counts)
        },

        "limitations": [
            "Generated by the executable itself",
            "Not independent forensic evidence",
            "Applicable to this ANY.RUN execution only"
        ],

        "events": records
    }

    print("\n--- GROUND-TRUTH REFERENCE ---")

    print("Run ID:", run_ids[0])

    print("Total events:", len(records))

    print("Successful events:", successful)

    print("Failed events:", failed)

    print("\nFeature event counts:")

    for feature, count in sorted(
        feature_counts.items()
    ):

        print(f"{feature}: {count}")

    return reference


def main():

    print("=" * 65)

    print("ForensicGap - Advanced Evidence Integration")

    print("=" * 65)

    memory_events = parse_memory()

    ground_truth = parse_ground_truth()

    write_json(
        OUTPUT / "triage_memory_events.json",
        memory_events
    )

    write_json(
        OUTPUT / "ground_truth_reference.json",
        ground_truth
    )

    print("\n--- OUTPUT SUMMARY ---")

    print(
        "Memory observations:",
        len(memory_events)
    )

    print(
        "Ground-truth records:",
        len(ground_truth["events"])
    )

    print("\nGenerated files:")

    print("triage_memory_events.json")

    print("ground_truth_reference.json")

    print("=" * 65)


if __name__ == "__main__":
    main()
