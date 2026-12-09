
from endpoint_parser.parsers import common


TOOL = "Browser Export"

ANALYSIS_ID = "CUSTOM_ENDPOINT_001"

SOURCE_DIRECTORIES = ["raw/browser", "exports"]

TIME_ALIASES = [
    "Last Visit Date/Time",
    "Last Visit Date",
    "Last Visit Time",
    "Visit Time",
    "Date/Time",
    "Date",
    "Timestamp",
    "Last Accessed",
    "Accessed"
]


def looks_like_browser_history(fieldnames):
    headers = common.header_set(fieldnames)

    if "url" not in headers:
        return False

    return bool({
        "last visit date/time",
        "last visit date",
        "last visit time",
        "visit time",
        "visit count",
        "date/time",
        "date",
        "timestamp",
        "last accessed",
        "accessed"
    } & headers)


def parse_browser_row(
    row, line_number, source_file, analysis_id,
    tool_version
):
    url = common.get_value(row, ["URL", "Url"])

    if url is None:
        return None

    timestamp_value = common.get_value(row, TIME_ALIASES)

    details = {
        "tool": TOOL,
        "tool_version": tool_version,
        "export_type": "browser_history",
        "url": url,
        "title": common.get_value(
            row, ["Title", "Page Title", "Name"]
        ),
        "browser": common.get_value(
            row,
            ["Web Browser", "Browser",
             "Program Name", "Program"]
        ),
        "user": common.get_value(
            row, ["User", "Username", "User Name"]
        ),
        "visit_count": common.to_int(
            common.get_value(
                row, ["Visit Count", "VisitCount", "Visits"]
            )
        ),
        "original_time": timestamp_value,
        "timezone": "source-utc-assumed",
        "run_id": common.extract_run_id(
            " ".join(
                str(value or "")
                for value in [
                    url,
                    common.get_value(
                        row, ["Title", "Page Title"]
                    )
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
        event_id=f"BROW-{line_number:04d}",
        analysis_id=analysis_id,
        category="network",
        action="browser_history_observed",
        target=url,
        observation_type="artifact_metadata",
        source_file=source_file,
        source_locator=f"row {line_number}",
        details=details,
        timestamp_utc=common.parse_timestamp_utc(
            timestamp_value, assume_utc=True
        ),
        relative_time_ms=None,
        process_name=None,
        process_id=None,
        parent_process_id=None,
        feature_ids=[]
    )


def parse_csv_file(
    file_path, case_root, analysis_id, tool_version
):
    fieldnames, records = common.read_csv_records(file_path)

    if not looks_like_browser_history(fieldnames):
        return []

    source_file = common.source_relative(case_root, file_path)

    events = []

    for line_number, row in records:
        event = parse_browser_row(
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

    if not looks_like_browser_history(list(first.keys())):
        return []

    source_file = common.source_relative(case_root, file_path)

    events = []

    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            continue

        event = parse_browser_row(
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

    return common.assign_event_ids(events, "BROW-")


def main():
    case_root = common.CASES_ROOT / "custom"

    events = parse_all(case_root)

    common.write_intermediate(
        "browser_events.json", events
    )

    print("=" * 65)
    print("ForensicGap - Browser History Parser")
    print("=" * 65)
    print(f"Extracted records: {len(events)}")


if __name__ == "__main__":
    main()
