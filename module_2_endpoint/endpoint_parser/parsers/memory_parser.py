
from endpoint_parser.parsers import common


TOOL = "ForensicGap Memory Export"

ANALYSIS_ID = "CUSTOM_ENDPOINT_001"

SOURCE_DIRECTORIES = ["raw/memory", "exports"]


def looks_like_memory(fieldnames):
    headers = common.header_set(fieldnames)

    if bool({
        "marker", "memorymarker", "memory marker",
        "signature", "memorysignature", "memory signature"
    } & headers):
        return True

    return bool(
        "memory" in headers
        and bool({
            "processname", "process name",
            "pid", "processid", "process id"
        } & headers)
    )


def parse_memory_row(
    row, line_number, source_file, analysis_id,
    tool_version
):
    marker = common.get_value(
        row,
        ["Marker", "MemoryMarker", "Memory Marker",
         "Signature", "MemorySignature"]
    )

    process_name = common.get_value(
        row,
        ["ProcessName", "Process Name",
         "Image", "Process"]
    )

    target = marker or process_name

    if target is None:
        return None

    timestamp_value = common.get_value(
        row,
        ["Timestamp", "Time", "UtcTime",
         "Date/Time", "Date"]
    )

    process_id = common.to_int(
        common.get_value(
            row, ["PID", "ProcessId", "Process ID"]
        )
    )

    details = {
        "tool": TOOL,
        "tool_version": tool_version,
        "source_type": "memory_marker",
        "marker": marker,
        "process_name": process_name,
        "process_id": process_id,
        "original_time": timestamp_value,
        "timezone": (
            "source-utc-assumed"
            if timestamp_value
            else "unknown"
        ),
        "run_id": common.extract_run_id(
            " ".join(
                str(value or "")
                for value in [
                    marker,
                    process_name
                ]
            )
        ),
        "raw_record": {
            key: value
            for key, value in row.items()
            if common.clean(value) is not None
        }
    }

    return common.make_event(
        event_id=f"MEM-{line_number:04d}",
        analysis_id=analysis_id,
        category="memory",
        action="memory_marker_observed",
        target=target,
        observation_type="artifact_metadata",
        source_file=source_file,
        source_locator=f"row {line_number}",
        details=details,
        timestamp_utc=common.parse_timestamp_utc(
            timestamp_value, assume_utc=True
        ),
        relative_time_ms=None,
        process_name=process_name,
        process_id=process_id,
        parent_process_id=None,
        feature_ids=[]
    )


def parse_csv_file(
    file_path, case_root, analysis_id, tool_version
):
    fieldnames, records = common.read_csv_records(file_path)

    if not looks_like_memory(fieldnames):
        return []

    source_file = common.source_relative(case_root, file_path)

    events = []

    for line_number, row in records:
        event = parse_memory_row(
            row,
            line_number,
            source_file,
            analysis_id,
            tool_version
        )

        if event is not None:
            events.append(event)

    return events


def parse_json_file(
    file_path, case_root, analysis_id, tool_version
):
    try:
        records = common.read_json_records(file_path)
    except (OSError, ValueError):
        return []

    if not records:
        return []

    first = records[0]

    if not isinstance(first, dict):
        return []

    if not looks_like_memory(list(first.keys())):
        return []

    source_file = common.source_relative(case_root, file_path)

    events = []

    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            continue

        event = parse_memory_row(
            record,
            index,
            source_file,
            analysis_id,
            tool_version
        )

        if event is not None:
            events.append(event)

    return events


def parse_file(file_path, case_root, analysis_id, tool_version):
    suffix = file_path.suffix.casefold()

    if suffix == ".csv":
        return parse_csv_file(
            file_path, case_root, analysis_id, tool_version
        )

    if suffix in {".json", ".jsonl"}:
        return parse_json_file(
            file_path, case_root, analysis_id, tool_version
        )

    return []


def parse_all(case_root, analysis_id=ANALYSIS_ID):
    metadata = common.load_case_metadata(case_root)

    tool_version = common.get_tool_version(
        metadata, TOOL
    )

    files = []

    for relative in SOURCE_DIRECTORIES:
        files.extend(
            common.list_files(
                case_root / relative,
                patterns=("*.csv", "*.json", "*.jsonl")
            )
        )

    events = []

    for file_path in common.dedupe_files(files):
        events.extend(
            parse_file(
                file_path,
                case_root,
                analysis_id,
                tool_version
            )
        )

    return common.assign_event_ids(events, "MEM-")


def main():
    case_root = common.CASES_ROOT / "custom"

    events = parse_all(case_root)

    common.write_intermediate(
        "memory_events.json", events
    )

    print("=" * 65)
    print("ForensicGap - Memory Marker Parser")
    print("=" * 65)
    print(f"Extracted records: {len(events)}")


if __name__ == "__main__":
    main()
