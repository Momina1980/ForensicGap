
from pathlib import PureWindowsPath

from endpoint_parser.parsers import common


SCHEDULED_TASK_TOOL = "Scheduled Task Export"

SERVICE_TOOL = "Service Export"

ANALYSIS_ID = "CUSTOM_ENDPOINT_001"

SOURCE_DIRECTORIES = ["exports", "raw/persistence"]


def looks_like_scheduled_task(fieldnames):
    headers = common.header_set(fieldnames)

    has_task = bool({
        "taskname", "task name", "taskpath", "task path"
    } & headers)

    has_detail = bool({
        "command", "action", "arguments",
        "exec", "program", "trigger"
    } & headers)

    return bool(has_task and has_detail)


def looks_like_service(fieldnames):
    headers = common.header_set(fieldnames)

    has_service = bool({
        "servicename", "service name",
        "displayname", "display name"
    } & headers)

    has_detail = bool({
        "imagepath", "image path", "binarypathname",
        "starttype", "start type", "state"
    } & headers)

    return bool(has_service and has_detail)


def build_task_target(task_name, task_path):
    task_name = common.clean(task_name)
    task_path = common.clean(task_path)

    if task_name is None:
        return task_path

    if task_path is None:
        return task_name

    if task_path.rstrip("\\").casefold().endswith(
        task_name.casefold()
    ):
        return task_path

    return str(PureWindowsPath(task_path) / task_name)


def parse_task_row(
    row, line_number, source_file, analysis_id,
    tool_version
):
    task_name = common.get_value(
        row, ["TaskName", "Task Name", "Name"]
    )

    task_path = common.get_value(
        row, ["TaskPath", "Task Path", "Path"]
    )

    target = build_task_target(task_name, task_path)

    if target is None:
        return None

    command = common.get_value(
        row,
        ["Command", "Action", "Exec", "Program",
         "TaskCommand"]
    )

    arguments = common.get_value(
        row,
        ["Arguments", "Args", "Parameters",
         "TaskArguments"]
    )

    timestamp_value = common.get_value(
        row,
        ["Date", "Timestamp", "Time",
         "RegistrationDate", "Registration Date",
         "Created", "LastRunTime", "Last Run Time"]
    )

    details = {
        "tool": SCHEDULED_TASK_TOOL,
        "tool_version": tool_version,
        "source_type": "scheduled_task",
        "task_name": task_name,
        "task_path": task_path,
        "command": command,
        "arguments": arguments,
        "author": common.get_value(
            row, ["Author", "User", "UserId", "RunAs"]
        ),
        "enabled": common.get_value(
            row, ["Enabled", "Status", "State"]
        ),
        "trigger": common.get_value(
            row, ["Trigger", "Schedule", "Triggers"]
        ),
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
                    target,
                    command,
                    arguments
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
        event_id=f"PERS-{line_number:04d}",
        analysis_id=analysis_id,
        category="system",
        action="scheduled_task_observed",
        target=target,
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


def parse_service_row(
    row, line_number, source_file, analysis_id,
    tool_version
):
    service_name = common.get_value(
        row, ["ServiceName", "Service Name", "Name"]
    )

    display_name = common.get_value(
        row, ["DisplayName", "Display Name"]
    )

    image_path = common.get_value(
        row,
        ["ImagePath", "Image Path", "BinaryPathName",
         "PathName", "Path"]
    )

    target = service_name or image_path or display_name

    if target is None:
        return None

    timestamp_value = common.get_value(
        row,
        ["Timestamp", "Time", "LastWriteTime",
         "Last Write Time", "Modified"]
    )

    details = {
        "tool": SERVICE_TOOL,
        "tool_version": tool_version,
        "source_type": "service",
        "service_name": service_name,
        "display_name": display_name,
        "image_path": image_path,
        "start_type": common.get_value(
            row, ["StartType", "Start Type", "Start"]
        ),
        "state": common.get_value(
            row, ["State", "Status"]
        ),
        "account": common.get_value(
            row,
            ["Account", "StartName", "LogOnAs",
             "Log On As", "User"]
        ),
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
                    service_name,
                    display_name,
                    image_path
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
        event_id=f"PERS-{line_number:04d}",
        analysis_id=analysis_id,
        category="system",
        action="service_observed",
        target=target,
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


def parser_for_headers(fieldnames):
    if looks_like_scheduled_task(fieldnames):
        return parse_task_row, SCHEDULED_TASK_TOOL

    if looks_like_service(fieldnames):
        return parse_service_row, SERVICE_TOOL

    return None, None


def parse_csv_file(
    file_path, case_root, analysis_id, metadata
):
    fieldnames, records = common.read_csv_records(file_path)

    if not fieldnames:
        return []

    parser, tool_name = parser_for_headers(fieldnames)

    if parser is None:
        return []

    source_file = common.source_relative(case_root, file_path)

    tool_version = common.get_tool_version(
        metadata, tool_name
    )

    events = []

    for line_number, row in records:
        event = parser(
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
    file_path, case_root, analysis_id, metadata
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

    parser, tool_name = parser_for_headers(
        list(first.keys())
    )

    if parser is None:
        return []

    source_file = common.source_relative(case_root, file_path)

    tool_version = common.get_tool_version(
        metadata, tool_name
    )

    events = []

    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            continue

        event = parser(
            record,
            index,
            source_file,
            analysis_id,
            tool_version
        )

        if event is not None:
            events.append(event)

    return events


def parse_file(file_path, case_root, analysis_id, metadata):
    suffix = file_path.suffix.casefold()

    if suffix == ".csv":
        return parse_csv_file(
            file_path, case_root, analysis_id, metadata
        )

    if suffix in {".json", ".jsonl"}:
        return parse_json_file(
            file_path, case_root, analysis_id, metadata
        )

    return []


def parse_all(case_root, analysis_id=ANALYSIS_ID):
    metadata = common.load_case_metadata(case_root)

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
                metadata
            )
        )

    return common.assign_event_ids(events, "PERS-")


def main():
    case_root = common.CASES_ROOT / "custom"

    events = parse_all(case_root)

    common.write_intermediate(
        "persistence_events.json", events
    )

    print("=" * 65)
    print("ForensicGap - Persistence Parser")
    print("=" * 65)
    print(f"Extracted records: {len(events)}")


if __name__ == "__main__":
    main()
