import re
from pathlib import Path, PureWindowsPath

from endpoint_parser.parsers import common
from endpoint_parser.utils.evidence_utils import (
    calculate_sha256,
    read_json
)


TOOL = "ForensicGap_Test.exe"

ANALYSIS_ID = "CUSTOM_ENDPOINT_001"

ARTIFACTS = {
    "Experiment_Profile.json": {
        "kind": "experiment_profile",
        "features": ["F15"]
    },
    "Experiment_Summary.json": {
        "kind": "experiment_summary",
        "features": ["F15"]
    },
    "Integrity_Before.txt": {
        "kind": "integrity_before",
        "features": ["F21"]
    },
    "Integrity_After.txt": {
        "kind": "integrity_after",
        "features": ["F21"]
    },
    "Integrity_Manifest.txt": {
        "kind": "integrity_manifest",
        "features": ["F21"]
    },
    "AI_Prompt_Trace.json": {
        "kind": "ai_prompt_trace",
        "features": ["F24"]
    },
    "AI_Generated_Analysis.txt": {
        "kind": "ai_generated_analysis",
        "features": ["F25"]
    },
    "AI_Decision_Provenance.txt": {
        "kind": "ai_decision_provenance",
        "features": ["F25"]
    },
    "Operation_BlueTrace.txt": {
        "kind": "recovered_file_artifact",
        "features": ["F04", "F06"]
    },
    "BlueTrace_Archived.txt": {
        "kind": "recovered_file_artifact",
        "features": ["F08"]
    },
    "Project_Nebula_Report.txt": {
        "kind": "recovered_file_artifact",
        "features": ["F18"]
    },
    "Nebula_Evidence_Archive.txt.gz": {
        "kind": "recovered_file_artifact",
        "features": ["F18"]
    }
}

TIMESTAMP_KEYS = [
    "summary_timestamp_utc",
    "timestamp_utc",
    "started_utc",
    "completed_utc",
    "start_time_utc",
    "end_time_utc",
    "started",
    "completed",
    "start_time",
    "end_time",
    "timestamp"
]

RELATIVE_KEYS = [
    "relative_time_ms",
    "elapsed_ms",
    "duration_ms",
    "elapsed",
    "duration"
]


def discover_artifacts(case_root):
    case_root = Path(case_root)

    found = []

    for path in case_root.rglob("*"):
        if not path.is_file():
            continue

        if path.name == "ground_truth.jsonl":
            continue

        if path.name in ARTIFACTS:
            found.append(path.resolve())

    return sorted(set(found))


def find_run_id(data):
    if isinstance(data, dict):
        for key, value in data.items():
            if (
                "run" in str(key).casefold()
                and "id" in str(key).casefold()
            ):
                run_id = common.extract_run_id(value)

                if run_id:
                    return run_id

        for value in data.values():
            run_id = find_run_id(value)

            if run_id:
                return run_id

    elif isinstance(data, list):
        for value in data:
            run_id = find_run_id(value)

            if run_id:
                return run_id

    elif isinstance(data, str):
        return common.extract_run_id(data)

    return None


def find_relative_ms(data):
    if isinstance(data, dict):
        for key in RELATIVE_KEYS:
            if key in data:
                value = common.parse_relative_ms(
                    data.get(key)
                )

                if value is not None:
                    return value

        for value in data.values():
            relative = find_relative_ms(value)

            if relative is not None:
                return relative

    elif isinstance(data, list):
        for value in data:
            relative = find_relative_ms(value)

            if relative is not None:
                return relative

    elif isinstance(data, str):
        match = re.search(
            r"(?:elapsed|relative|duration)[_ ]?ms\s*[:=]\s*(\d+)",
            data,
            re.IGNORECASE
        )

        if match:
            return int(match.group(1))

    return None


def find_timestamp(data):
    if isinstance(data, dict):
        for key in TIMESTAMP_KEYS:
            value = common.clean(data.get(key))

            if value is not None:
                return key, value

        for value in data.values():
            key, timestamp = find_timestamp(value)

            if timestamp is not None:
                return key, timestamp

    elif isinstance(data, list):
        for value in data:
            key, timestamp = find_timestamp(value)

            if timestamp is not None:
                return key, timestamp

    return None, None


def extract_hash_entries(text):
    patterns = [
        re.compile(
            r"^(?P<hash>[A-Fa-f0-9]{64})\s+[* ]?(?P<path>.+)$"
        ),
        re.compile(
            r"^(?P<path>.+?)\s*[,;:=]\s*"
            r"(?P<hash>[A-Fa-f0-9]{64})\s*$"
        ),
        re.compile(
            r"^(?:SHA256|SHA-256)\s*[\(\[]?"
            r"(?P<path>.+?)[\)\]]?\s*=\s*"
            r"(?P<hash>[A-Fa-f0-9]{64})\s*$",
            re.IGNORECASE
        ),
        re.compile(
            r"^(?P<path>.+?)\s+"
            r"(?P<hash>[A-Fa-f0-9]{64})\s*$"
        )
    ]

    entries = []
    seen = set()

    for line_number, line in enumerate(
        text.splitlines(), start=1
    ):
        stripped = line.strip()

        if not stripped:
            continue

        for pattern in patterns:
            match = pattern.match(stripped)

            if not match:
                continue

            recorded_hash = match.group("hash").lower()
            raw_path = common.clean(match.group("path"))

            if raw_path is None:
                continue

            key = (recorded_hash, raw_path)

            if key in seen:
                continue

            seen.add(key)

            entries.append({
                "line_number": line_number,
                "recorded_sha256": recorded_hash,
                "path": raw_path,
                "raw_line": stripped
            })

            break

    return entries


def manifest_label(raw_path):
    text = common.clean(raw_path)

    if text is None or any(
        separator in text for separator in ["\\", "/", ":"]
    ):
        return None

    normalized = re.sub(
        r"\b(?:sha[-\s]?256|sha256|hash)\b",
        "",
        text,
        flags=re.IGNORECASE
    )

    normalized = re.sub(
        r"\s+", " ", normalized
    ).strip(" .:-_").casefold()

    if normalized in {"before", "after", "archive"}:
        return normalized

    return None


def manifest_file_context(text):
    context = {}

    pattern = re.compile(
        r"^\s*(?P<label>Before|After|Archive)\s+file\s*:"
        r"\s*(?P<path>.+?)\s*$",
        re.IGNORECASE
    )

    for line in text.splitlines():
        match = pattern.match(line)

        if not match:
            continue

        context[match.group("label").casefold()] = common.clean(
            match.group("path")
        )

    return context


def archive_candidates(case_root):
    root = Path(case_root).resolve()

    archive_suffixes = {
        ".gz", ".zip", ".7z", ".rar", ".tar",
        ".tgz", ".bz2", ".xz"
    }

    candidates = [
        path.resolve()
        for path in root.rglob("*")
        if path.is_file()
        and path.suffix.casefold() in archive_suffixes
    ]

    if len(candidates) == 1:
        return candidates

    named = [
        path for path in candidates
        if "archive" in path.name.casefold()
    ]

    if len(named) == 1:
        return named

    return candidates


def resolve_manifest_label(case_root, label, context):
    target = context.get(label)

    if target:
        resolved = resolve_manifest_path(case_root, target)

        if resolved is not None:
            return resolved

    defaults = {
        "before": "Integrity_Before.txt",
        "after": "Integrity_After.txt"
    }

    if label in defaults:
        resolved = resolve_manifest_path(
            case_root, defaults[label]
        )

        if resolved is not None:
            return resolved

    if label == "archive":
        candidates = archive_candidates(case_root)

        if len(candidates) == 1:
            return candidates[0]

    return None


def resolve_manifest_entry(case_root, raw_path, context):
    label = manifest_label(raw_path)

    if label is not None:
        resolved = resolve_manifest_label(
            case_root, label, context
        )

        return (
            resolved,
            "resolved_label" if resolved else "unresolved_label",
            label
        )

    resolution = resolve_manifest_path_details(case_root, raw_path)

    resolved = resolution["resolved_path"]

    entry_status = resolution["status"]

    if entry_status == "resolved":
        entry_status = "resolved_path"
    elif entry_status == "unmatched":
        entry_status = "unresolved_path"

    return (
        resolved,
        entry_status,
        None
    )


def resolve_manifest_path_details(case_root, raw_path):
    text = common.clean(raw_path)

    if text is None:
        return {
            "resolved_path": None,
            "status": "unmatched",
            "candidates": []
        }

    text = text.strip('"').replace("/", "\\")

    root = Path(case_root).resolve()

    direct = (root / text).resolve()

    direct_candidates = []

    if direct.is_relative_to(root) and direct.is_file():
        direct_candidates.append(direct)

    suffix_candidates = []

    parts = PureWindowsPath(text).parts

    for start in range(len(parts)):
        candidate = root / Path(*parts[start:])

        try:
            resolved = candidate.resolve()
        except OSError:
            continue

        if resolved.is_relative_to(root) and resolved.is_file():
            suffix_candidates.append(resolved)

    prefix_candidates = sorted(set(direct_candidates + suffix_candidates))

    name = PureWindowsPath(text).name

    if prefix_candidates:
        if len(prefix_candidates) == 1:
            return {
                "resolved_path": prefix_candidates[0],
                "status": "resolved",
                "candidates": []
            }

        return {
            "resolved_path": None,
            "status": "ambiguous_match",
            "candidates": [str(path) for path in prefix_candidates]
        }

    matches = [
        path.resolve()
        for path in root.rglob(name)
        if path.is_file()
    ]

    unique_matches = sorted(set(matches))

    if not unique_matches:
        return {
            "resolved_path": None,
            "status": "unmatched",
            "candidates": []
        }

    if len(unique_matches) == 1:
        return {
            "resolved_path": unique_matches[0],
            "status": "resolved",
            "candidates": []
        }

    return {
        "resolved_path": None,
        "status": "ambiguous_match",
        "candidates": [str(path) for path in unique_matches]
    }


def resolve_manifest_path(case_root, raw_path):
    return resolve_manifest_path_details(
        case_root, raw_path
    )["resolved_path"]


def base_details(path, case_root, kind, features):
    return {
        "tool": TOOL,
        "tool_version": None,
        "source_type": kind,
        "self_reported": True,
        "independent_evidence": False,
        "file_sha256": calculate_sha256(path),
        "file_size_bytes": path.stat().st_size,
        "file_modified_utc": common.file_modified_utc(path),
        "feature_mapping_type": "candidate_association",
        "run_id": None,
        "original_time": None,
        "timezone": "unknown",
        "source_file": common.source_relative(
            case_root, path
        )
    }


def parse_experiment_json(
    path, case_root, analysis_id, kind, features,
    default_tool_version
):
    source_file = common.source_relative(case_root, path)

    details = base_details(
        path, case_root, kind, features
    )

    data = None
    parse_error = None

    try:
        data = read_json(path)
    except (OSError, ValueError) as error:
        parse_error = str(error)

    program_summary_timestamp = None
    program_process_id = None

    if data is not None:
        run_id = find_run_id(data)
        relative_time_ms = find_relative_ms(data)
        timestamp_key, timestamp_value = find_timestamp(data)

        timestamp_utc = common.parse_timestamp_utc(
            timestamp_value,
            assume_utc=bool(
                timestamp_key
                and "utc" in timestamp_key.casefold()
            )
        )

        if isinstance(data, dict):
            program_summary_timestamp = common.clean(
                data.get("summary_timestamp_utc")
            )
            program_process_id = common.to_int(
                data.get("process_id")
            )

        tool_version = (
            common.clean(
                data.get("emulator_version")
                or data.get("program_version")
                or data.get("version")
            )
            if isinstance(data, dict)
            else None
        ) or default_tool_version

        details.update({
            "tool_version": tool_version,
            "run_id": run_id,
            "relative_time_ms": relative_time_ms,
            "original_time": timestamp_value,
            "timezone": (
                "source-reported"
                if timestamp_value
                else "unknown"
            ),
            "program_reported_summary_timestamp_utc": (
                program_summary_timestamp
            ),
            "program_reported_process_id": (
                program_process_id
            ),
            "program_reported_fields": {
                "summary_timestamp_utc": (
                    program_summary_timestamp
                ),
                "process_id": program_process_id
            },
            "content": data
        })
    else:
        relative_time_ms = None
        timestamp_utc = None
        details["parse_error"] = parse_error

    action = (
        "experiment_profile_recovered"
        if kind == "experiment_profile"
        else "experiment_summary_recovered"
    )

    return [common.make_event(
        event_id="C1ART-0001",
        analysis_id=analysis_id,
        category="other",
        action=action,
        target=source_file,
        observation_type="artifact_metadata",
        source_file=source_file,
        source_locator="file",
        details=details,
        timestamp_utc=timestamp_utc,
        relative_time_ms=relative_time_ms,
        process_name=TOOL,
        process_id=program_process_id,
        parent_process_id=None,
        feature_ids=features
    )]


def parse_integrity_file(
    path, case_root, analysis_id, kind, features,
    default_tool_version
):
    source_file = common.source_relative(case_root, path)

    text = common.safe_read_text(path)

    entries = extract_hash_entries(text)

    context = manifest_file_context(text)

    details = base_details(
        path, case_root, kind, features
    )

    details.update({
        "tool_version": default_tool_version,
        "manifest_source": source_file,
        "manifest_kind": kind,
        "entry_count": len(entries)
    })

    if not entries:
        details["content"] = text

        return [common.make_event(
            event_id="C1ART-0001",
            analysis_id=analysis_id,
            category="integrity",
            action="integrity_artifact_recovered",
            target=source_file,
            observation_type="artifact_metadata",
            source_file=source_file,
            source_locator="file",
            details=details,
            timestamp_utc=None,
            relative_time_ms=None,
            process_name=TOOL,
            process_id=None,
            parent_process_id=None,
            feature_ids=features
        )]

    events = []

    for index, entry in enumerate(entries, start=1):
        resolved, resolution_status, label = (
            resolve_manifest_entry(
                case_root, entry["path"], context
            )
        )

        actual_sha256 = (
            calculate_sha256(resolved)
            if resolved
            else None
        )

        resolved_path = (
            common.source_relative(case_root, resolved)
            if resolved
            else None
        )

        resolution = resolve_manifest_path_details(
            case_root, entry["path"]
        )

        entry_details = dict(details)

        entry_details.update({
            "recorded_sha256": entry["recorded_sha256"],
            "actual_sha256": actual_sha256,
            "path_exists": resolved is not None,
            "resolution_status": resolution_status,
            "manifest_label": label,
            "resolved_path": resolved_path,
            "hash_algorithm": "SHA-256",
            "hash_match": (
                actual_sha256 is not None
                and actual_sha256
                == entry["recorded_sha256"]
            ),
            "raw_line": entry["raw_line"],
            "ambiguous_candidates": (
                resolution["candidates"]
                if resolution_status == "ambiguous_match"
                else []
            )
        })

        events.append(common.make_event(
            event_id=f"C1ART-{index:04d}",
            analysis_id=analysis_id,
            category="integrity",
            action="integrity_manifest_entry_observed",
            target=resolved_path or entry["path"],
            observation_type="artifact_metadata",
            source_file=source_file,
            source_locator=f"line {entry['line_number']}",
            details=entry_details,
            timestamp_utc=None,
            relative_time_ms=None,
            process_name=TOOL,
            process_id=None,
            parent_process_id=None,
            feature_ids=features
        ))

    return events


def parse_ai_file(
    path, case_root, analysis_id, kind, features,
    default_tool_version
):
    source_file = common.source_relative(case_root, path)

    details = base_details(
        path, case_root, kind, features
    )

    text = common.safe_read_text(path)

    data = None

    if path.suffix.casefold() == ".json":
        try:
            data = read_json(path)
        except (OSError, ValueError):
            data = None

    content = data if data is not None else text

    run_id = (
        find_run_id(data)
        if data is not None
        else common.extract_run_id(text)
    )

    relative_time_ms = (
        find_relative_ms(data)
        if data is not None
        else find_relative_ms(text)
    )

    timestamp_key, timestamp_value = (
        find_timestamp(data)
        if data is not None
        else (None, None)
    )

    timestamp_utc = common.parse_timestamp_utc(
        timestamp_value,
        assume_utc=bool(
            timestamp_key
            and "utc" in timestamp_key.casefold()
        )
    )

    simulation = True
    external_api_called = False

    if isinstance(data, dict):
        if isinstance(data.get("simulation"), bool):
            simulation = data["simulation"]

        if isinstance(
            data.get("external_api_called"), bool
        ):
            external_api_called = data[
                "external_api_called"
            ]

    details.update({
        "tool_version": default_tool_version,
        "simulation": simulation,
        "external_api_called": external_api_called,
        "run_id": run_id,
        "relative_time_ms": relative_time_ms,
        "original_time": timestamp_value,
        "timezone": (
            "source-reported"
            if timestamp_value
            else "unknown"
        ),
        "content": content
    })

    return [common.make_event(
        event_id="C1ART-0001",
        analysis_id=analysis_id,
        category="ai_simulation",
        action="mock_ai_artifact_recovered",
        target=source_file,
        observation_type="artifact_metadata",
        source_file=source_file,
        source_locator="file",
        details=details,
        timestamp_utc=timestamp_utc,
        relative_time_ms=relative_time_ms,
        process_name=TOOL,
        process_id=None,
        parent_process_id=None,
        feature_ids=features
    )]


def parse_artifact(path, case_root, analysis_id, default_tool_version):
    config = ARTIFACTS.get(path.name)

    if config is None:
        return []

    kind = config["kind"]
    features = config["features"]

    if kind in {
        "experiment_profile",
        "experiment_summary"
    }:
        return parse_experiment_json(
            path,
            case_root,
            analysis_id,
            kind,
            features,
            default_tool_version
        )

    if kind.startswith("integrity_"):
        return parse_integrity_file(
            path,
            case_root,
            analysis_id,
            kind,
            features,
            default_tool_version
        )

    if kind == "recovered_file_artifact":
        source_file = common.source_relative(case_root, path)
        details = base_details(path, case_root, kind, features)
        details.update({
            "tool_version": default_tool_version,
            "artifact_scope": "recovered_artifact_metadata",
            "artifact_name": path.name,
            "artifact_path": source_file,
            "artifact_sha256": details["file_sha256"],
            "operation_claim": "presence_or_state_only",
            "claims_not_supported": [
                "read",
                "write",
                "rename",
                "delete"
            ],
            "claim_limitation": (
                "Presence and file state are directly observed; "
                "operations on the file require operation telemetry."
            )
        })
        return [common.make_event(
            event_id="C1ART-0001",
            analysis_id=analysis_id,
            category="filesystem",
            action="recovered_file_artifact_observed",
            target=source_file,
            observation_type="artifact_metadata",
            source_file=source_file,
            source_locator="file",
            details=details,
            timestamp_utc=None,
            relative_time_ms=None,
            process_name=None,
            process_id=None,
            parent_process_id=None,
            feature_ids=features
        )]

    return parse_ai_file(
        path,
        case_root,
        analysis_id,
        kind,
        features,
        default_tool_version
    )


def parse_all(case_root, analysis_id=ANALYSIS_ID):
    metadata = common.load_case_metadata(case_root)

    default_tool_version = common.get_tool_version(
        metadata, TOOL
    )

    events = []

    for path in discover_artifacts(case_root):
        events.extend(
            parse_artifact(
                path,
                case_root,
                analysis_id,
                default_tool_version
            )
        )

    return common.assign_event_ids(events, "C1ART-")


def main():
    case_root = common.CASES_ROOT / "custom"

    events = parse_all(case_root)

    for index, event in enumerate(events, start=1):
        event["event_id"] = f"C1ART-{index:04d}"

    common.write_intermediate(
        "case1_artifacts_events.json", events
    )

    print("=" * 65)
    print("ForensicGap - Case 1 Artifacts Parser")
    print("=" * 65)
    print(f"Extracted records: {len(events)}")
    print(
        "Ground truth files kept separate:",
        len(common.ground_truth_files(case_root))
    )


if __name__ == "__main__":
    main()