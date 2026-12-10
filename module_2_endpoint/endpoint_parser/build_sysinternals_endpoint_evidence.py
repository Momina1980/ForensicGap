
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from endpoint_parser.parsers import (
    case2_exports_parser,
    evtx_parser,
    mft_usn_parser,
    persistence_parser,
    prefetch_amcache_parser,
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

CASE_ROOT = ROOT / "cases" / "sysinternals"

SCHEMA = BASE / "schemas" / "sandbox_evidence.schema.json"

CASE_ID = "FG_SYSINTERNALS_001"

ANALYSIS_ID = "SYS_ENDPOINT_001"

EVENT_PREFIX = "EP_SYSINTERNALS_"


def enrich_event(event, identity_status):
    common.ensure_event_keys(event)

    event["analysis_id"] = ANALYSIS_ID
    event["evidence_source"] = "endpoint"
    event["feature_ids"] = []

    details = event["details"]

    details.pop("feature_mapping_type", None)

    details["sample_identity_verification"] = (
        identity_status
    )

    details["relative_time_basis"] = (
        "endpoint_reported_time"
        if event.get("relative_time_ms") is not None
        else "unknown"
    )

    details.setdefault(
        "process_attribution", "unknown"
    )

    if event["category"] in {
        "filesystem", "registry"
    }:
        details["normalized_target"] = (
            common.normalize_case2_path(
                event.get("target")
            )
        )
    else:
        details["normalized_target"] = (
            common.normalize_text(
                event.get("target")
            )
        )

    return event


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


def missing_evidence_notes(parser_events):
    labels = {
        "evtx": "Sysmon/Security EVTX",
        "mft_usn": "MFT/USN",
        "prefetch_amcache": "Prefetch/Amcache",
        "registry": "Registry",
        "case2_exports": "Autopsy/FTK export",
        "persistence": "Scheduled task/service export"
    }

    return [
        f"No parsed {label} observations were available."
        for key, label in labels.items()
        if not parser_events.get(key)
    ]


def build_limitations(
    parser_events, identity, events
):
    grouped_count = common.grouped_event_count(events)

    limitations = [
        "Challenge 7 image was analyzed read-only and "
        "was never booted.",
        "No memory dump or live telemetry was assumed "
        "available.",
        "AmCache proves presence, not execution.",
        "Published findings are hypotheses until "
        "independently recovered from the image.",
        "Missing artifacts are reported as collection "
        "gaps, not as evidence of absence.",
        "Feature IDs are intentionally empty for Case 2.",
        "No controlled ground truth is available for "
        "Case 2.",
        "sample_identity_verification: "
        + identity["status"],
        "Timestamps are source-utc-assumed; the collection "
        "did not declare a timezone, so the UTC basis must "
        "be confirmed before publishing a timeline.",
        "Case 2 exports are tool-generated CSV/JSON "
        "artifacts; native EVTX, registry hives, Prefetch, "
        "and Amcache files were not parsed directly.",
        "Raw native Prefetch .pf files and Amcache.hve are "
        "staged but not parsed; only PECmd/AmcacheParser "
        "CSV exports are parsed.",
        "Browser history, hosts file, scheduled-task, "
        "service, sample-identity export, and Autopsy/FTK "
        "export were not available; these are collection "
        "gaps, not evidence of absence.",
        "The output retains both repeated Amcache and "
        "RECmd export rows across source files.",
        (
            f"Event count is {len(events)} normalized rows; "
            f"grouping repeated export records gives "
            f"{grouped_count} distinct artifact observations."
        )
    ]

    limitations.extend(
        missing_evidence_notes(parser_events)
    )

    if identity["status"] == "unverified_reference_hash":
        limitations.append(
            "Reference SHA-256 retained; in-image hash "
            "verification is pending."
        )

    amcache_identity = common.amcache_identity_evidence(
        parser_events.get("prefetch_amcache", [])
    )

    if amcache_identity["sha1_matches_reference"]:
        limitations.append(
            "Amcache SHA-1 "
            + amcache_identity["amcache_sha1"]
            + " matches the reference sample SHA-1; this "
            "supports identity but is not an in-image "
            "SHA-256 verification."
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

        if event.get("feature_ids") != []:
            raise ValueError(
                f"Feature IDs must be empty: {event['event_id']}"
            )

        if "feature_mapping_type" in event["details"]:
            raise ValueError(
                f"Unexpected feature mapping: {event['event_id']}"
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
    print("Feature mapping exclusions: PASSED")
    print("Schema validation: PASSED")


def main():
    print("=" * 65)
    print(
        "ForensicGap - SysInternals Endpoint Evidence Builder"
    )
    print("=" * 65)

    identity = common.sample_identity_status(
        "sysinternals", CASE_ROOT
    )

    parser_events = {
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
        "case2_exports": (
            case2_exports_parser.parse_all(
                CASE_ROOT, ANALYSIS_ID
            )
        ),
        "persistence": persistence_parser.parse_all(
            CASE_ROOT, ANALYSIS_ID
        )
    }

    events = []

    for records in parser_events.values():
        events.extend(records)

    events = [
        enrich_event(event, identity["status"])
        for event in events
    ]

    events = common.assign_event_ids(
        events, EVENT_PREFIX
    )

    metadata = common.load_case_metadata(CASE_ROOT)

    operating_system = (
        common.clean(metadata.get("operating_system"))
        or "Windows (Challenge 7 image; actual build pending)"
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

    amcache_identity = common.amcache_identity_evidence(
        parser_events.get("prefetch_amcache", [])
    )

    analysis = {
        "analysis_id": ANALYSIS_ID,
        "platform": "windows_endpoint",
        "operating_system": operating_system,
        "run_id": None,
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
        "time_basis": "source-utc-assumed",
        "identity_evidence": identity,
        "sample_identity_evidence": amcache_identity,
        "limitations": build_limitations(
            parser_events, identity, events
        )
    }

    document = {
        "schema_version": "1.0.0",
        "case_id": CASE_ID,
        "sample": {
            "name": common.SYS_SAMPLE_NAME,
            "sha256": common.SYS_SHA256,
            "sample_type": "malware",
            "size_bytes": None
        },
        "analyses": [analysis],
        "events": events
    }

    validate_document(document, CASE_ROOT)

    output_file = (
        OUTPUT / "sysinternals_endpoint_evidence.json"
    )

    write_json(output_file, document)

    print("\n--- SUMMARY ---")
    print("Case ID:", CASE_ID)
    print("Analysis ID:", ANALYSIS_ID)
    print("Sample identity:", identity["status"])
    print("Total observations:", len(events))
    print(
        "Grouped observations:",
        common.grouped_event_count(events)
    )

    for source, records in parser_events.items():
        print(f"{source}: {len(records)}")

    print("\nFinal output:")
    print(output_file)
    print("=" * 65)


if __name__ == "__main__":
    main()
