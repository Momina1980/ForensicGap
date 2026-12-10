
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from endpoint_parser.parsers import common
from endpoint_parser.utils.evidence_utils import (
    read_json,
    verify_inventory,
    write_json
)


BASE = Path(__file__).resolve().parent

ROOT = BASE.parent

OUTPUT = ROOT / "output"

CASES_ROOT = ROOT / "cases"

EXPECTED_DIRECTORIES = {
    "custom": [
        "raw/procmon",
        "raw/evtx",
        "raw/registry",
        "raw/filesystem",
        "raw/memory",
        "exports",
        "screenshots",
        "reference"
    ],
    "sysinternals": [
        "raw/evtx",
        "raw/registry",
        "raw/filesystem",
        "raw/browser",
        "exports",
        "screenshots"
    ]
}

CASE_CONFIG = {
    "custom": {
        "case_id": "FG_CUSTOM_001",
        "evidence_file": (
            OUTPUT / "custom_endpoint_evidence.json"
        ),
        "sample": {
            "name": common.CUSTOM_SAMPLE_NAME,
            "sha256": common.CUSTOM_SHA256,
            "sample_type": "benign_emulator",
            "size_bytes": common.CUSTOM_SAMPLE_SIZE
        }
    },
    "sysinternals": {
        "case_id": "FG_SYSINTERNALS_001",
        "evidence_file": (
            OUTPUT / "sysinternals_endpoint_evidence.json"
        ),
        "sample": {
            "name": common.SYS_SAMPLE_NAME,
            "sha256": common.SYS_SHA256,
            "sample_type": "malware",
            "size_bytes": None
        }
    }
}


def relative_to_root(path):
    try:
        return Path(path).resolve().relative_to(
            ROOT.resolve()
        ).as_posix()
    except ValueError:
        return str(path)


def folder_info(case_root, relative):
    path = case_root / relative

    if not path.is_dir():
        return {
            "path": relative,
            "status": "MISSING",
            "file_count": 0,
            "files": []
        }

    files = sorted(
        path.rglob("*")
    )

    files = [
        item for item in files
        if item.is_file()
        and item.name != ".gitkeep"
    ]

    return {
        "path": relative,
        "status": "PRESENT" if files else "EMPTY",
        "file_count": len(files),
        "files": [
            item.resolve().relative_to(
                case_root.resolve()
            ).as_posix()
            for item in files
        ]
    }


def integrity_info(case_root):
    inventory = (
        case_root / "Evidence_SHA256_Inventory.csv"
    )

    info = {
        "inventory": relative_to_root(inventory),
        "status": "INVENTORY_MISSING",
        "total_files": 0,
        "verified": 0,
        "mismatch": 0,
        "missing": 0,
        "invalid_path": 0,
        "files": []
    }

    if not inventory.is_file():
        return info

    try:
        results = verify_inventory(case_root)
    except Exception as error:
        info["status"] = "ERROR"
        info["error"] = str(error)
        return info

    counts = Counter(
        result["status"] for result in results
    )

    info.update({
        "total_files": len(results),
        "verified": counts["VERIFIED"],
        "mismatch": counts["MISMATCH"],
        "missing": counts["MISSING"],
        "invalid_path": counts["INVALID_PATH"],
        "files": results
    })

    if results and counts["VERIFIED"] == len(results):
        info["status"] = "VERIFIED"
    elif counts["VERIFIED"] == 0:
        info["status"] = "FAILED"
    else:
        info["status"] = "PARTIAL"

    return info


def load_evidence(evidence_file):
    if not evidence_file.is_file():
        return None, "Evidence JSON not built"

    try:
        return read_json(evidence_file), None
    except (OSError, ValueError) as error:
        return None, str(error)


def case_summary(case_name):
    config = CASE_CONFIG[case_name]

    case_root = CASES_ROOT / case_name

    metadata = common.load_case_metadata(case_root)

    identity = common.sample_identity_status(
        case_name, case_root
    )

    data, error = load_evidence(
        config["evidence_file"]
    )

    if data is not None:
        events = data.get("events", [])
        analyses = data.get("analyses", [])
        sample = data.get("sample", config["sample"])
        limitations = []

        for analysis in analyses:
            limitations.extend(
                analysis.get("limitations", [])
            )

        source_files = sorted({
            source
            for analysis in analyses
            for source in analysis.get(
                "source_files", []
            )
        })

        status = "EVIDENCE_PRESENT"
    else:
        events = []
        analyses = []
        sample = config["sample"]
        limitations = [error]
        source_files = []
        status = (
            "EVIDENCE_UNREADABLE"
            if config["evidence_file"].is_file()
            else "EVIDENCE_NOT_BUILT"
        )

    category_counts = Counter(
        event.get("category", "other")
        for event in events
    )

    observation_type_counts = Counter(
        event.get("observation_type", "unknown")
        for event in events
    )

    collection = {
        relative: folder_info(case_root, relative)
        for relative in EXPECTED_DIRECTORIES[case_name]
    }

    return {
        "case_id": config["case_id"],
        "evidence_file": relative_to_root(
            config["evidence_file"]
        ),
        "status": status,
        "sample": sample,
        "analysis_count": len(analyses),
        "event_count": len(events),
        "normalized_row_count": len(events),
        "grouped_artifact_count": (
            common.grouped_event_count(events)
        ),
        "count_basis": {
            "normalized_observations": len(events),
            "grouped_distinct_artifacts": (
                common.grouped_event_count(events)
            )
        },
        "time_basis": (
            analyses[0].get("time_basis")
            if analyses
            else None
        ),
        "identity_evidence": (
            analyses[0].get("sample_identity_evidence")
            if analyses
            else None
        ),
        "category_counts": dict(
            sorted(category_counts.items())
        ),
        "observation_type_counts": dict(
            sorted(observation_type_counts.items())
        ),
        "source_files": source_files,
        "collection": collection,
        "collection_notes_present": (
            (case_root / "collection_notes.md").is_file()
        ),
        "integrity": integrity_info(case_root),
        "identity_verification": identity,
        "tools": common.collect_tool_versions(
            events, metadata
        ),
        "limitations": limitations
    }


def build_overall(cases):
    total_events = sum(
        case["event_count"] for case in cases.values()
    )

    total_analyses = sum(
        case["analysis_count"] for case in cases.values()
    )

    total_grouped = sum(
        case["grouped_artifact_count"]
        for case in cases.values()
    )

    built_cases = [
        name
        for name, case in cases.items()
        if case["status"] == "EVIDENCE_PRESENT"
    ]

    integrity_statuses = {
        name: case["integrity"]["status"]
        for name, case in cases.items()
    }

    identity_statuses = {
        name: case["identity_verification"]["status"]
        for name, case in cases.items()
    }

    integrity_issues = {
        name: status
        for name, status in integrity_statuses.items()
        if status in {
            "FAILED", "PARTIAL", "ERROR",
            "INVENTORY_MISSING"
        }
    }

    if (
        len(built_cases) == len(cases)
        and not integrity_issues
        and total_events > 0
    ):
        status = "READY_FOR_HANDOVER"
    elif (
        len(built_cases) == len(cases)
        and total_events > 0
    ):
        status = "EVIDENCE_PRESENT_WITH_INTEGRITY_ISSUES"
    elif len(built_cases) == len(cases):
        status = "EVIDENCE_BUILT_WITHOUT_OBSERVATIONS"
    else:
        status = "INCOMPLETE"

    tools = {}

    for case in cases.values():
        for tool, versions in case["tools"].items():
            tools.setdefault(tool, set()).update(versions)

    return {
        "status": status,
        "cases_built": sorted(built_cases),
        "cases_missing": sorted(
            set(cases) - set(built_cases)
        ),
        "total_event_count": total_events,
        "total_normalized_row_count": total_events,
        "total_grouped_artifact_count": total_grouped,
        "total_analysis_count": total_analyses,
        "integrity_statuses": integrity_statuses,
        "identity_verification_statuses": (
            identity_statuses
        ),
        "tools": {
            tool: sorted(versions)
            for tool, versions in sorted(tools.items())
        },
        "limitation_count": sum(
            len(case["limitations"])
            for case in cases.values()
        )
    }


def main():
    print("=" * 65)
    print("ForensicGap - Endpoint Evidence Summary Builder")
    print("=" * 65)

    cases = {
        name: case_summary(name)
        for name in CASE_CONFIG
    }

    document = {
        "module": "module_2_endpoint",
        "schema_version": "1.0.0",
        "generated_utc": datetime.now(
            timezone.utc
        ).isoformat().replace("+00:00", "Z"),
        "cases": cases,
        "overall": build_overall(cases)
    }

    output_file = (
        OUTPUT / "endpoint_evidence_summary.json"
    )

    write_json(output_file, document)

    print("\n--- CASE SUMMARY ---")

    for name, case in cases.items():
        print(
            f"{name}: {case['status']} | "
            f"events={case['event_count']} | "
            f"grouped={case['grouped_artifact_count']} | "
            f"integrity={case['integrity']['status']} | "
            f"identity={case['identity_verification']['status']}"
        )

    print("\n--- OVERALL ---")
    print("Status:", document["overall"]["status"])
    print(
        "Total events:",
        document["overall"]["total_event_count"]
    )
    print(
        "Total grouped artifacts:",
        document["overall"]["total_grouped_artifact_count"]
    )

    print("\nFinal output:")
    print(output_file)
    print("=" * 65)


if __name__ == "__main__":
    main()
