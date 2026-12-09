
import re
from pathlib import PureWindowsPath

from endpoint_parser.parsers import common


TOOL = "Process Monitor"

ANALYSIS_ID = "CUSTOM_ENDPOINT_001"

SOURCE_DIRECTORIES = ["raw/procmon", "exports"]

SKIP_OPERATIONS = {
    "closefile",
    "regclosekey",
    "thread exit",
    "thread exit."
}

PROCESS_ACTIONS = {
    "process create": "process_created",
    "process start": "process_created",
    "process started": "process_created",
    "process exit": "process_terminated",
    "process terminate": "process_terminated",
    "process terminated": "process_terminated",
    "thread create": "thread_created",
    "thread start": "thread_created",
    "thread exit": "thread_terminated"
}


def looks_like_procmon(fieldnames):
    headers = common.header_set(fieldnames)

    return (
        "operation" in headers
        and "process name" in headers
        and (
            "path" in headers
            or "detail" in headers
        )
    )


def classify_operation(operation):
    normalized = str(operation or "").strip().casefold()

    if not normalized:
        return None

    if normalized in SKIP_OPERATIONS:
        return None

    if normalized in PROCESS_ACTIONS:
        return "process", PROCESS_ACTIONS[normalized]

    if normalized.startswith("thread "):
        if "create" in normalized or "start" in normalized:
            return "process", "thread_created"

        if "exit" in normalized or "terminate" in normalized:
            return "process", "thread_terminated"

    if (
        normalized.startswith("tcp ")
        or normalized.startswith("udp ")
    ):
        if "connect" in normalized:
            return "network", "network_connection_observed"

        if "send" in normalized:
            return "network", "network_send"

        if "receive" in normalized:
            return "network", "network_receive"

        if "disconnect" in normalized:
            return "network", "network_disconnect"

        if "accept" in normalized:
            return "network", "network_accept"

        if "bind" in normalized:
            return "network", "network_bind"

        return "network", "network_operation_observed"

    if normalized.startswith("reg"):
        if "setvalue" in normalized:
            return "registry", "registry_value_written"

        if "deletevalue" in normalized:
            return "registry", "registry_value_deleted"

        if "createkey" in normalized:
            return "registry", "registry_key_created"

        if "deletekey" in normalized:
            return "registry", "registry_key_deleted"

        if "renamekey" in normalized:
            return "registry", "registry_key_renamed"

        if "queryvalue" in normalized:
            return "registry", "registry_value_read"

        if "openkey" in normalized:
            return "registry", "registry_key_observed"

        if "querykey" in normalized:
            return "registry", "registry_key_observed"

        if "setkey" in normalized:
            return "registry", "registry_key_changed"

        return "registry", "registry_operation_observed"

    if normalized.startswith("query") and "file" in normalized:
        return None

    if "read" in normalized and "file" in normalized:
        return "filesystem", "file_read"

    if "write" in normalized and "file" in normalized:
        return "filesystem", "file_written"

    if "rename" in normalized:
        return "filesystem", "file_renamed"

    if "delete" in normalized or "disposition" in normalized:
        return "filesystem", "file_delete_requested"

    if "create" in normalized and "file" in normalized:
        return "filesystem", "file_opened_or_created"

    if "seteof" in normalized or "endoffile" in normalized:
        return "filesystem", "file_truncated"

    if "setallocation" in normalized:
        return "filesystem", "file_size_changed"

    if "setbasicinformation" in normalized:
        return "filesystem", "file_attributes_changed"

    if "queryopen" in normalized:
        return "filesystem", "file_metadata_observed"

    if "file" in normalized:
        return "filesystem", "file_operation_observed"

    return None


def parse_file(
    file_path, case_root, analysis_id, tool_version,
    assume_utc=False
):
    fieldnames, records = common.read_csv_records(file_path)

    if not looks_like_procmon(fieldnames):
        return []

    source_file = common.source_relative(case_root, file_path)

    events = []

    for index, (line_number, row) in enumerate(records, start=1):
        operation = common.get_value(
            row, ["Operation"]
        )

        classification = classify_operation(operation)

        if classification is None:
            continue

        category, action = classification

        process_value = common.get_value(
            row,
            ["Process Name", "Process", "Image"]
        )

        process_name = (
            PureWindowsPath(process_value).name
            if process_value
            else None
        )

        target = common.get_value(
            row, ["Path", "Target", "Target Path"]
        )

        if target is None:
            target = common.get_value(
                row, ["Detail", "Details"]
            )

        if target is None:
            target = process_value

        if target is None:
            continue

        timestamp_value = common.get_value(
            row,
            ["Time of Day", "Time", "Timestamp", "TimeCreated"]
        )

        timestamp_utc = common.parse_timestamp_utc(
            timestamp_value, assume_utc=assume_utc
        )

        relative_time_ms = common.parse_relative_ms(
            common.get_value(
                row,
                ["Relative Time", "RelativeTime",
                 "Elapsed Time", "ElapsedTime"]
            )
        )

        process_id = common.to_int(
            common.get_value(
                row, ["PID", "Process ID", "ProcessId"]
            )
        )

        parent_process_id = common.to_int(
            common.get_value(
                row,
                ["Parent PID", "ParentProcessId",
                 "Parent Process ID"]
            )
        )

        detail = common.get_value(
            row, ["Detail", "Details"]
        )

        details = {
            "tool": TOOL,
            "tool_version": tool_version,
            "event_class": common.get_value(
                row, ["Event Class", "EventClass"]
            ),
            "operation": operation,
            "result": common.get_value(row, ["Result"]),
            "detail": detail,
            "process_image": process_value,
            "original_time": timestamp_value,
            "timezone": (
                "source-utc-assumed"
                if assume_utc
                else "source-local-unconfirmed"
            ),
            "run_id": common.extract_run_id(
                " ".join(
                    str(value or "")
                    for value in [
                        target,
                        process_value,
                        detail
                    ]
                )
            ),
            "raw_record": {
                key: value
                for key, value in row.items()
                if common.clean(value) is not None
            }
        }

        if detail:
            child_match = re.search(
                r"PID:\s*(\d+)", detail
            )

            if child_match:
                details["child_process_id"] = int(
                    child_match.group(1)
                )

        events.append(
            common.make_event(
                event_id=f"PROC-{index:04d}",
                analysis_id=analysis_id,
                category=category,
                action=action,
                target=target,
                observation_type="direct_event",
                source_file=source_file,
                source_locator=f"row {line_number}",
                details=details,
                timestamp_utc=timestamp_utc,
                relative_time_ms=relative_time_ms,
                process_name=process_name,
                process_id=process_id,
                parent_process_id=parent_process_id,
                feature_ids=[]
            )
        )

    return events


def parse_all(case_root, analysis_id=ANALYSIS_ID):
    metadata = common.load_case_metadata(case_root)

    tool_version = common.get_tool_version(
        metadata, TOOL
    )

    assume_utc = common.metadata_assumes_utc(metadata)

    files = []

    for relative in SOURCE_DIRECTORIES:
        files.extend(
            common.list_files(case_root / relative)
        )

    events = []

    for file_path in common.dedupe_files(files):
        events.extend(
            parse_file(
                file_path,
                case_root,
                analysis_id,
                tool_version,
                assume_utc
            )
        )

    return common.assign_event_ids(events, "PROC-")


def main():
    case_root = common.CASES_ROOT / "custom"

    events = parse_all(case_root)

    common.write_intermediate(
        "procmon_events.json", events
    )

    print("=" * 65)
    print("ForensicGap - Procmon Parser")
    print("=" * 65)
    print(f"Extracted records: {len(events)}")


if __name__ == "__main__":
    main()
