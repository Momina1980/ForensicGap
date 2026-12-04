from pathlib import Path
from collections import Counter
import re
import json

from jsonschema import Draft202012Validator

from sandbox_parser.utils.evidence_utils import (
    read_json,
    write_json,
    verify_inventory
)


ROOT = Path(__file__).resolve().parents[1]

BASE = ROOT / "sandbox_reports" / "sysinternals"

OUTPUT = ROOT / "sandbox_parser" / "output"

SCHEMA = (
    ROOT / "sandbox_parser" / "schemas"
    / "sandbox_evidence.schema.json"
)

CASE_ID = "FG_SYSINTERNALS_001"

ANALYSIS_ID = "SYS_ANYRUN_001"

EXPECTED_SHA256 = (
    "72e6d1728a546c2f3ee32c063ed09fa6"
    "ba8c46ac33b0dd2e354087c1ad26ef48"
)


def normalize(value):

    return " ".join(
        str(value or "").casefold().split()
    )


def normalize_path(value):

    return str(value or "").strip(
        '"'
    ).replace("/", "\\").casefold()


def add_reference(primary, secondary):

    references = primary["details"].setdefault(
        "additional_source_references", []
    )

    references.append({
        "event_id": secondary["event_id"],
        "source_file": secondary["source_file"],
        "source_locator": secondary["source_locator"],
        "original_observation": secondary
    })


def main():

    # 1. Verify collected evidence integrity

    integrity = verify_inventory(BASE)

    if not integrity or any(
        item["status"] != "VERIFIED"
        for item in integrity
    ):
        raise ValueError(
            "Evidence integrity verification failed"
        )

    # 2. Load parser outputs

    filesystem = read_json(
        OUTPUT / "sysinternals_filesystem_events.json"
    )

    registry = read_json(
        OUTPUT / "sysinternals_registry_events.json"
    )

    network = read_json(
        OUTPUT / "sysinternals_network_events.json"
    )

    process = read_json(
        OUTPUT / "sysinternals_process_events.json"
    )

    report = read_json(
        OUTPUT / "sysinternals_report_events.json"
    )

    metadata = read_json(
        OUTPUT / "sysinternals_report_metadata.json"
    )

    iocs = read_json(
        OUTPUT / "sysinternals_iocs.json"
    )

    if metadata["sample"]["sha256"].lower() != (
        EXPECTED_SHA256
    ):
        raise ValueError("Unexpected sample identity")

    raw_count = sum(map(len, [
        filesystem,
        registry,
        network,
        process,
        report
    ]))

    # 3. Start with detailed HTML observations
    # and independently collected text logs.

    events = (
        filesystem
        + registry
        + network
        + report
    )

    merged = []

    # 4. Merge overlapping process and behavior records

    for item in process:

        candidates = []

        for existing in report:

            same_category = (
                item["category"] == existing["category"]
            )

            same_process = (
                normalize(item.get("process_name"))
                == normalize(existing.get("process_name"))
            )

            if not same_category or not same_process:
                continue

            if item["category"] == "process":

                if existing.get("process_id") == 320:
                    candidates.append(existing)

            elif item["category"] == "behavioral_indicator":

                if (
                    existing.get("process_id") == 320
                    and normalize(item["target"])
                    == normalize(existing["target"])
                ):
                    candidates.append(existing)

        if len(candidates) == 1:

            primary = candidates[0]

            add_reference(primary, item)

            for key, value in item["details"].items():

                if key not in primary["details"]:
                    primary["details"][key] = value

            if primary.get("relative_time_ms") is None:
                primary["relative_time_ms"] = item.get(
                    "relative_time_ms"
                )

            merged.append({
                "retained_event": primary["event_id"],
                "merged_event": item["event_id"],
                "reason": (
                    "Matching process or behavioral "
                    "observation within the same report"
                )
            })

        else:

            events.append(item)

    # 5. Identify matching filesystem observations.
    # Keep both records because the report may describe
    # different aspects of the same artifact.

    filesystem_links = []

    for item in filesystem:

        for existing in report:

            if existing["category"] != "filesystem":
                continue

            same_path = (
                normalize_path(item["target"])
                == normalize_path(existing["target"])
            )

            md5_a = normalize(
                item["details"].get("hash")
            )

            md5_b = normalize(
                existing["details"].get("md5")
            )

            if same_path and md5_a and md5_a == md5_b:

                filesystem_links.append({
                    "event_a": item["event_id"],
                    "event_b": existing["event_id"],
                    "relationship": "same_reported_artifact",
                    "basis": "Matching path and MD5",
                    "independent_activity_confirmed": False
                })

                item["details"].setdefault(
                    "related_event_ids", []
                ).append(existing["event_id"])

                existing["details"].setdefault(
                    "related_event_ids", []
                ).append(item["event_id"])

    # 6. Normalize common evidence metadata

    for event in events:

        event["analysis_id"] = ANALYSIS_ID
        event["feature_ids"] = []

        details = event["details"]

        details.setdefault(
            "relative_time_basis",
            "sandbox_reported_time"
            if event.get("relative_time_ms") is not None
            else "unknown"
        )

        if event["category"] == "filesystem":

            details["normalized_target"] = normalize_path(
                event["target"]
            )

        elif event["category"] == "registry":

            details["normalized_target"] = normalize_path(
                event["target"]
            )

        else:

            details["normalized_target"] = normalize(
                event["target"]
            )

        details.setdefault(
            "process_attribution",
            "unknown"
        )

    # 7. Construct final analysis metadata

    analysis = metadata["analysis"]

    analysis["source_files"] = sorted(
        item["file"].replace("\\", "/")
        for item in integrity
    )

    analysis["limitations"].extend([
        "Filesystem metadata does not establish exact operations",
        "Registry log contains three writes without process IDs",
        "DNS records lack direct process attribution",
        "IOC entries are not independent runtime events",
        "Sandbox and endpoint observations may differ by environment",
        "HTML and detailed logs originate from the same sandbox run",
        "PDF retained for reference; not independently parsed",
        "Standalone MITRE log retained as supporting evidence"
    ])

    final = {
        "schema_version": "1.0.0",
        "case_id": CASE_ID,
        "sample": metadata["sample"],
        "analyses": [analysis],
        "events": events
    }

    # 8. Validate schema

    schema = read_json(SCHEMA)

    Draft202012Validator(schema).validate(final)

    # 9. Validate unique IDs and source references

    ids = [event["event_id"] for event in events]

    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate event IDs found")

    valid_sources = set(analysis["source_files"])

    for event in events:

        source = event["source_file"].replace(
            "\\", "/"
        )

        if source not in valid_sources:
            raise ValueError(
                f"Invalid source reference: {source}"
            )

    # 10. Generate evidence summary

    summary = {
        "case_id": CASE_ID,
        "raw_observations": raw_count,
        "merged_observations": len(merged),
        "retained_observations": len(events),
        "separate_ioc_entries": len(iocs),
        "linked_filesystem_observations": len(
            filesystem_links
        ),
        "category_counts": dict(Counter(
            event["category"] for event in events
        )),
        "observation_type_counts": dict(Counter(
            event["observation_type"]
            for event in events
        )),
        "integrity_verified_files": len(integrity),
        "schema_validation": "PASSED",
        "endpoint_verification": "PENDING",
        "ground_truth_available": False
    }

    review = {
        "case_id": CASE_ID,
        "merged_records": merged,
        "filesystem_relationships": filesystem_links
    }

    # 11. Save final outputs

    write_json(
        OUTPUT / "sysinternals_sandbox_evidence.json",
        final
    )

    write_json(
        OUTPUT / "sysinternals_duplicate_review.json",
        review
    )

    write_json(
        OUTPUT / "sysinternals_evidence_summary.json",
        summary
    )

    write_json(
        OUTPUT / "sysinternals_integrity_results.json",
        integrity
    )

    print("=" * 65)
    print("ForensicGap - SysInternals Evidence Integration")
    print("=" * 65)

    print(json.dumps(summary, indent=2))

    print("\nGenerated files:")

    print("sysinternals_sandbox_evidence.json")
    print("sysinternals_duplicate_review.json")
    print("sysinternals_evidence_summary.json")
    print("sysinternals_integrity_results.json")

    print("\nIntegration completed successfully.")


if __name__ == "__main__":
    main()