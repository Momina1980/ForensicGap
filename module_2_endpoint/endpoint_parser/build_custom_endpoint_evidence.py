
import json
from pathlib import Path, PureWindowsPath

from jsonschema import Draft202012Validator, FormatChecker

from endpoint_parser.parsers import (
    browser_parser,
    case1_artifacts_parser,
    evtx_parser,
    memory_parser,
    mft_usn_parser,
    persistence_parser,
    prefetch_amcache_parser,
    procmon_parser,
    registry_parser
)
from endpoint_parser.parsers import common
from endpoint_parser.utils.evidence_utils import (
    read_json,
    write_json
)


BASE = Path(__file__).resolve().parent

ROOT = BASE.parent

OUTPUT = ROOT / "output"

CASE_ROOT = ROOT / "cases" / "custom"

SCHEMA = BASE / "schemas" / "sandbox_evidence.schema.json"

CASE_ID = "FG_CUSTOM_001"

ANALYSIS_ID = "CUSTOM_ENDPOINT_001"

EVENT_PREFIX = "EP_CUSTOM_"


def file_name(value):
    if not value:
        return ""

    text = str(value).replace("/", "\\")

    return PureWindowsPath(text).name.casefold()


def assign_feature_ids(event):
    target = str(event.get("target") or "")
    target_lower = target.casefold()

    name = file_name(target)

    process_name = str(
        event.get("process_name") or ""
    ).casefold()

    action = str(
        event.get("action") or ""
    ).casefold()

    details = event.get("details") or {}

    content = json.dumps(
        details, default=str
    ).casefold()

    key_path = str(
        details.get("key_path") or target
    ).casefold()

    value_name = str(
        details.get("value_name") or ""
    ).casefold()

    category = str(
        event.get("category") or ""
    ).casefold()

    source_type = str(
        details.get("source_type") or ""
    ).casefold()

    features = {
        str(feature).strip()
        for feature in (event.get("feature_ids") or [])
        if str(feature).strip()
    }

    if category == "process" and (
        "forensicgap_test.exe" in process_name
        or "forensicgap_test.exe" in target_lower
    ):
        features.add("F01")

    if category == "process" and (
        "calc.exe" in process_name
        or "calc.exe" in target_lower
    ):
        features.add("F02")

    if "fg_artifactvault" in target_lower:
        features.add("F03")

    if name == "operation_bluetrace.txt":
        features.update({"F04", "F06"})

        if "read" in action:
            features.add("F05")

        if "write" in action or "modify" in action:
            features.add("F06")

    if name == "bluetrace_replica.txt":
        features.add("F07")

    if name == "bluetrace_archived.txt":
        features.add("F08")

    if name == "fg_temporarytrace.txt":
        features.add("F09")

    if name in {
        "experiment_profile.json",
        "experiment_summary.json"
    } or source_type in {
        "experiment_profile",
        "experiment_summary"
    }:
        features.add("F15")

    if name in {
        "project_nebula_report.txt",
        "nebula_evidence_archive.txt.gz"
    }:
        features.add("F18")

    if name in {
        "integrity_before.txt",
        "integrity_after.txt",
        "integrity_manifest.txt"
    } or source_type.startswith("integrity_"):
        features.add("F21")

    if name == "ai_prompt_trace.json" or source_type == "ai_prompt_trace":
        features.add("F24")

    if name in {
        "ai_generated_analysis.txt",
        "ai_decision_provenance.txt"
    } or source_type in {
        "ai_generated_analysis",
        "ai_decision_provenance"
    }:
        features.add("F25")

    if (
        "fg_nebula_memory_marker_2026_" in target_lower
        or "fg_nebula_memory_marker_2026_" in content
    ):
        features.add("F19")

    if (
        "systeminfo" in target_lower
        or "getsysteminfo" in target_lower
        or "processor" in target_lower
    ):
        features.add("F14")

    if "stage" in target_lower or "stage" in content:
        features.add("F23")

    if (
        "forensicgap\\bluetrace" in key_path
        or "forensicgap/bluetrace" in key_path
    ):
        features.add("F10")

    if value_name == "experimentstatus":
        features.add("F11")

    if value_name == "temporarymarker":
        features.add("F12")

    return sorted(features)


def enrich_event(event):
    common.ensure_event_keys(event)

    event["analysis_id"] = ANALYSIS_ID
    event["evidence_source"] = "endpoint"

    details = event["details"]

    details["feature_mapping_type"] = (
        "candidate_association"
    )

    details["relative_time_basis"] = (
        "endpoint_reported_time"
        if event.get("relative_time_ms") is not None
        else "unknown"
    )

    if event["category"] in {
        "filesystem", "registry"
    }:
        details["normalized_target"] = (
            common.normalize_case1_path(
                event.get("target")
            )
        )

    event["feature_ids"] = assign_feature_ids(event)

    return event


def collect_run_ids(events):
    run_ids = set()

    for event in events:
        details = event.get("details") or {}

        run_id = common.extract_run_id(
            details.get("run_id")
        )

        if run_id is None:
            run_id = common.extract_run_id(
                event.get("target")
            )

        if run_id:
            run_ids.add(run_id)

    return run_ids


def analysis_source_files(case_root, events):
    files = {
        event["source_file"]
        for event in events
        if event.get("source_file")
    }

    candidates = [
        case_root / "Evidence_SHA256_Inventory.csv",
        case_root / "collection_notes.md"
    ]

    for pattern in [
        "collection_metadata.json",
        "sample_identity*.json",
        "sample_identity*.csv"
    ]:
        candidates.extend(
            case_root.rglob(pattern)
        )

    for candidate in candidates:
        if (
            candidate.is_file()
            and candidate.resolve().is_relative_to(
                case_root.resolve()
            )
        ):
            files.add(
                candidate.resolve().relative_to(
                    case_root.resolve()
                ).as_posix()
            )

    return sorted(files)


def missing_evidence_notes(parser_events, case_root):
    notes = []

    labels = {
        "procmon": "Procmon",
        "evtx": "Sysmon/Security EVTX",
        "mft_usn": "MFT/USN",
        "prefetch_amcache": "Prefetch/Amcache",
        "registry": "Registry",
        "case1_artifacts": "Case 1 experiment artifact",
        "browser": "Browser history",
        "memory": "Memory marker",
        "persistence": "Scheduled task/service"
    }

    for key, label in labels.items():
        if not parser_events.get(key):
            notes.append(
                f"No parsed {label} observations were available."
            )

    if common.ground_truth_files(case_root):
        notes.append(
            "ground_truth.jsonl is retained separately "
            "and is not merged into endpoint events."
        )
    else:
        notes.append(
            "No separate ground_truth.jsonl was present."
        )

    return notes


def build_limitations(
    parser_events, case_root, run_ids, identity
):
    limitations = [
        "Endpoint observations derive from exported "
        "forensic artifacts; live telemetry was not "
        "assumed available.",
        "Missing artifacts are reported as collection "
        "gaps, not as evidence of absence.",
        "Feature IDs are candidate associations, not "
        "verified behavior.",
        "Native EVTX logs and .hiv registry hives were "
        "staged but were not parsed; only CSV, JSON, and "
        ".reg exports are supported.",
        "Procmon, MFT/USN, Prefetch/Amcache, browser, "
        "memory, and persistence telemetry were not "
        "present for this Case 1 collection.",
        "Recovered files and registry snapshots establish "
        "presence or state only; read, write, rename, and "
        "delete claims require operation telemetry.",
        "Case 1 summary timestamp and process ID are "
        "program-reported metadata from Experiment_Summary.json."
    ]

    limitations.extend(
        missing_evidence_notes(
            parser_events, case_root
        )
    )

    if len(run_ids) > 1:
        limitations.append(
            "Multiple run IDs were observed; analysis "
            "run_id was set to null."
        )

    if identity["status"] != "verified_in_vm_hash":
        limitations.append(
            "Approved sample SHA-256 is a reference value; "
            "in-VM executable hash verification was not "
            "present."
        )

    return limitations


def validate_document(document, case_root):
    schema = read_json(SCHEMA)

    Draft202012Validator.check_schema(schema)

    validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )

    errors = list(validator.iter_errors(document))

    if errors:
        print("\n--- VALIDATION ERRORS ---")

        for error in errors:
            location = "/".join(
                str(part)
                for part in error.absolute_path
            )

            print(f"{location}: {error.message}")

        raise ValueError(
            f"Schema validation failed: {len(errors)} errors"
        )

    ids = [
        event["event_id"] for event in document["events"]
    ]

    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate event IDs found")

    analysis_ids = {
        analysis["analysis_id"]
        for analysis in document["analyses"]
    }

    root = case_root.resolve()

    for event in document["events"]:
        if event["analysis_id"] not in analysis_ids:
            raise ValueError(
                f"Unknown analysis ID: {event['event_id']}"
            )

        source = (
            root / event["source_file"]
        ).resolve()

        if not source.is_relative_to(root):
            raise ValueError(
                f"Invalid evidence path: {source}"
            )

        if not source.is_file():
            raise FileNotFoundError(
                f"Missing evidence source: {source}"
            )

        missing_keys = set(
            common.EVENT_DEFAULTS
        ) - set(event)

        if missing_keys:
            raise ValueError(
                f"Missing event keys: {sorted(missing_keys)}"
            )

    print("Unique event IDs: PASSED")
    print("Analysis references: PASSED")
    print("Evidence source references: PASSED")
    print("Schema validation: PASSED")


def main():
    print("=" * 65)
    print("ForensicGap - Custom Endpoint Evidence Builder")
    print("=" * 65)

    parser_events = {
        "procmon": procmon_parser.parse_all(
            CASE_ROOT, ANALYSIS_ID
        ),
        "evtx": evtx_parser.parse_all(
            CASE_ROOT, ANALYSIS_ID
        ),
        "mft_usn": mft_usn_parser.parse_all(
            CASE_ROOT, ANALYSIS_ID
        ),
        "prefetch_amcache": (
            prefetch_amcache_parser.parse_all(
                CASE_ROOT, ANALYSIS_ID
            )
        ),
        "registry": registry_parser.parse_all(
            CASE_ROOT, ANALYSIS_ID
        ),
        "case1_artifacts": (
            case1_artifacts_parser.parse_all(
                CASE_ROOT, ANALYSIS_ID
            )
        ),
        "browser": browser_parser.parse_all(
            CASE_ROOT, ANALYSIS_ID
        ),
        "memory": memory_parser.parse_all(
            CASE_ROOT, ANALYSIS_ID
        ),
        "persistence": persistence_parser.parse_all(
            CASE_ROOT, ANALYSIS_ID
        )
    }

    events = []

    for records in parser_events.values():
        events.extend(records)

    events = [
        enrich_event(event) for event in events
    ]

    events = common.assign_event_ids(
        events, EVENT_PREFIX
    )

    run_ids = collect_run_ids(events)

    identity = common.sample_identity_status(
        "custom", CASE_ROOT
    )

    metadata = common.load_case_metadata(CASE_ROOT)

    operating_system = (
        common.clean(metadata.get("operating_system"))
        or "Windows (actual build pending)"
    )

    network_configuration = (
        common.clean(
            metadata.get("network_configuration")
        )
        or "unknown"
    ).casefold()

    if network_configuration not in {
        "enabled", "disabled", "unknown"
    }:
        network_configuration = "unknown"

    run_id = None

    if len(run_ids) == 1:
        run_id = next(iter(run_ids))
    elif not run_ids:
        run_id = common.extract_run_id(
            metadata.get("run_id")
        )

    limitations = build_limitations(
        parser_events, CASE_ROOT, run_ids, identity
    )

    analysis = {
        "analysis_id": ANALYSIS_ID,
        "platform": "windows_endpoint",
        "operating_system": operating_system,
        "run_id": run_id,
        "report_url": None,
        "network_configuration": network_configuration,
        "verdict": None,
        "threat_score": None,
        "source_files": analysis_source_files(
            CASE_ROOT, events
        ),
        "normalized_row_count": len(events),
        "grouped_artifact_count": (
            common.grouped_event_count(events)
        ),
        "identity_evidence": identity,
        "limitations": limitations
    }

    document = {
        "schema_version": "1.0.0",
        "case_id": CASE_ID,
        "sample": {
            "name": common.CUSTOM_SAMPLE_NAME,
            "sha256": common.CUSTOM_SHA256,
            "sample_type": "benign_emulator",
            "size_bytes": common.CUSTOM_SAMPLE_SIZE
        },
        "analyses": [analysis],
        "events": events
    }

    validate_document(document, CASE_ROOT)

    output_file = OUTPUT / "custom_endpoint_evidence.json"

    write_json(output_file, document)

    print("\n--- SUMMARY ---")
    print("Case ID:", CASE_ID)
    print("Analysis ID:", ANALYSIS_ID)
    print("Run ID:", run_id)
    print("Sample identity:", identity["status"])
    print("Total observations:", len(events))

    for source, records in parser_events.items():
        print(f"{source}: {len(records)}")

    print("\nFinal output:")
    print(output_file)
    print("=" * 65)


if __name__ == "__main__":
    main()
