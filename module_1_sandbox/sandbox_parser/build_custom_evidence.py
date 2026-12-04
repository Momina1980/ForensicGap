
from pathlib import Path
from collections import Counter
import re

from jsonschema import Draft202012Validator, FormatChecker

from sandbox_parser.utils.evidence_utils import (
    read_json,
    write_json
)


BASE = Path(__file__).resolve().parent

OUTPUT = BASE / "output"

SCHEMA = (
    BASE
    / "schemas"
    / "sandbox_evidence.schema.json"
)

EVIDENCE_ROOT = (
    BASE.parent
    / "sandbox_reports"
    / "custom_executable"
)

CASE_ID = "FG_CUSTOM_001"

EXPECTED_SHA256 = (
    "D7B75E23EAE7A78C0141AD179B79FF2"
    "ECA28B0CA750F1ABF5CB1ED06314D7F8A"
)

EVENT_FILES = [
    "anyrun_filesystem_events.json",
    "anyrun_registry_events.json",
    "anyrun_report_events.json",
    "triage_report_events.json",
    "triage_memory_events.json"
]


def load_events():

    events = []

    print("\n--- LOADING EVIDENCE ---")

    for filename in EVENT_FILES:

        path = OUTPUT / filename

        if not path.is_file():

            raise FileNotFoundError(
                f"Required output missing: {filename}"
            )

        records = read_json(path)

        if not isinstance(records, list):

            raise ValueError(
                f"Invalid event list: {filename}"
            )

        if not records:

            raise ValueError(
                f"No observations in {filename}"
            )

        events.extend(records)

        print(
            f"[LOADED] {filename}: "
            f"{len(records)} records"
        )

    return events


def normalize_path(path):

    return path.replace("\\", "/").lower()


def enrich_events(events):

    for event in events:

        details = event["details"]

        # Preserve original evidence target.
        target = event["target"]

        if event["category"] in [
            "filesystem",
            "registry"
        ]:

            normalized = normalize_path(target)

            # Remove execution-specific run identifier
            # only from the comparison field.
            normalized = re.sub(
                r"fg_run_\d+_\d+",
                "fg_run_<run_id>",
                normalized
            )

            details["normalized_target"] = normalized

        # Feature IDs are associations, not proof.
        details["feature_mapping_type"] = (
            "candidate_association"
        )

        if event["relative_time_ms"] is not None:

            details["relative_time_basis"] = (
                "sandbox_reported_time"
            )

    return events


def get_analyses(events):

    anyrun_metadata = read_json(
        OUTPUT / "anyrun_report_metadata.json"
    )

    triage_metadata = read_json(
        OUTPUT / "triage_report_metadata.json"
    )

    for metadata in [
        anyrun_metadata,
        triage_metadata
    ]:

        sample_hash = metadata["sample"]["sha256"]

        if sample_hash.upper() != EXPECTED_SHA256:

            raise ValueError(
                "Sample identity mismatch"
            )

    analyses = [
        anyrun_metadata["analysis"],
        triage_metadata["analysis"]
    ]

    for analysis in analyses:

        analysis_id = analysis["analysis_id"]

        matching = [
            event for event in events
            if event["analysis_id"] == analysis_id
        ]

        source_files = set(
            analysis["source_files"]
        )

        source_files.update(
            event["source_file"]
            for event in matching
        )

        analysis["source_files"] = sorted(
            source_files
        )

        run_ids = {
            event["details"]["run_id"]
            for event in matching
            if event["details"].get("run_id")
        }

        if len(run_ids) == 1:

            analysis["run_id"] = next(
                iter(run_ids)
            )

        elif len(run_ids) > 1:

            raise ValueError(
                f"Conflicting run IDs: {analysis_id}"
            )

    return analyses


def check_references(document):

    event_ids = set()

    analysis_ids = {
        analysis["analysis_id"]
        for analysis in document["analyses"]
    }

    for event in document["events"]:

        event_id = event["event_id"]

        if event_id in event_ids:

            raise ValueError(
                f"Duplicate event ID: {event_id}"
            )

        event_ids.add(event_id)

        if event["analysis_id"] not in analysis_ids:

            raise ValueError(
                f"Unknown analysis ID: {event_id}"
            )

        source = (
            EVIDENCE_ROOT / event["source_file"]
        ).resolve()

        if not source.is_relative_to(
            EVIDENCE_ROOT.resolve()
        ):

            raise ValueError(
                f"Invalid evidence path: {source}"
            )

        if not source.is_file():

            raise FileNotFoundError(
                f"Missing evidence source: {source}"
            )

    print("Unique event IDs: PASSED")
    print("Analysis references: PASSED")
    print("Evidence source references: PASSED")


def validate_document(document):

    schema = read_json(SCHEMA)

    Draft202012Validator.check_schema(schema)

    validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )

    errors = list(
        validator.iter_errors(document)
    )

    if errors:

        print("\n--- VALIDATION ERRORS ---")

        for error in errors:

            location = "/".join(
                str(part)
                for part in error.absolute_path
            )

            print(
                f"{location}: {error.message}"
            )

        raise ValueError(
            f"Schema validation failed: "
            f"{len(errors)} errors"
        )

    print("JSON schema validation: PASSED")


def main():

    print("=" * 65)

    print(
        "ForensicGap - Custom Evidence Integration"
    )

    print("=" * 65)

    events = load_events()

    events = enrich_events(events)

    analyses = get_analyses(events)

    document = {
        "schema_version": "1.0.0",

        "case_id": CASE_ID,

        "sample": {
            "name": "ForensicGap_Test.exe",

            "sha256": EXPECTED_SHA256.lower(),

            "sample_type": "benign_emulator",

            "size_bytes": 3552225
        },

        "analyses": analyses,

        "events": events
    }

    print("\n--- VALIDATION ---")

    check_references(document)

    validate_document(document)

    output_file = (
        OUTPUT / "custom_sandbox_evidence.json"
    )

    write_json(
        output_file,
        document
    )

    print("\n--- EVIDENCE SOURCE SUMMARY ---")

    for source, count in Counter(
        event["evidence_source"]
        for event in events
    ).items():

        print(f"{source}: {count}")

    print("\n--- EVIDENCE CATEGORY SUMMARY ---")

    for category, count in sorted(
        Counter(
            event["category"]
            for event in events
        ).items()
    ):

        print(f"{category}: {count}")

    print("\n--- OBSERVATION TYPE SUMMARY ---")

    for observation, count in Counter(
        event["observation_type"]
        for event in events
    ).items():

        print(f"{observation}: {count}")

    print("\n--- FINAL SUMMARY ---")

    print("Case ID:", CASE_ID)

    print("Sandbox analyses:", len(analyses))

    print("Total observations:", len(events))

    print("Ground truth included: NO")

    print("Schema validation: PASSED")

    print("\nFinal output:")

    print(output_file)

    print("=" * 65)


if __name__ == "__main__":
    main()
