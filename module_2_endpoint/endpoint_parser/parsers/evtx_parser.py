import json
import re
from pathlib import PureWindowsPath

from endpoint_parser.parsers import common


ANALYSIS_ID = "CUSTOM_ENDPOINT_001"

SOURCE_DIRECTORIES = ["raw/evtx", "exports"]


def looks_like_evtx(fieldnames):
    headers = common.header_set(fieldnames)

    if "operation" in headers and "process name" in headers:
        return False

    if "eventid" in headers or "event id" in headers:
        time_fields = {
            "timecreated", "timestamp", "utctime", "time",
            "@timestamp", "eventtime"
        }

        detail_fields = {
            "channel", "provider", "payload", "payloaddata1",
            "ruletitle", "details", "image",
            "newprocessname", "targetfilename",
            "targetobject"
        }

        return bool(time_fields & headers) and bool(
            detail_fields & headers
        )

    if "ruletitle" in headers and "timestamp" in headers:
        return True

    if "payloaddata1" in headers:
        return True

    return False


def detect_export_type(fieldnames):
    headers = common.header_set(fieldnames)

    if (
        "ruletitle" in headers
        or "mitretags" in headers
        or "mitre tactics" in headers
        or "evtxfile" in headers
    ):
        return "hayabusa"

    if (
        "payloaddata1" in headers
        or "mapdescription" in headers
        or "eventrecordid" in headers
    ):
        return "evtxecmd"

    if (
        "utctime" in headers
        or "processguid" in headers
    ):
        return "sysmon_csv"

    if (
        "newprocessname" in headers
        or "creatorprocessname" in headers
    ):
        return "security_4688"

    return "generic_evtx"


def payload_value(row, names):
    payload_fields = []

    for key, value in (row or {}).items():
        normalized = str(key).casefold()

        if (
            normalized.startswith("payload")
            or normalized in {
                "details", "extrafieldinfo",
                "message"
            }
        ):
            payload_fields.append(str(value or ""))

    for name in names:
        pattern = re.compile(
            rf"{re.escape(name)}\s*[:=]\s*([^;\n\r]+)",
            re.IGNORECASE
        )

        for field in payload_fields:
            match = pattern.search(field)

            if match:
                value = common.clean(match.group(1))

                if value is not None:
                    return value

    return None


def row_value(row, aliases, payload_names=None):
    value = common.get_value(row, aliases)

    if value is None and payload_names:
        value = payload_value(row, payload_names)

    return value


def event_source(row):
    provider = (
        row_value(row, ["Provider", "ProviderName"]) or ""
    ).casefold()

    channel = (
        row_value(row, ["Channel", "ChannelName", "LogName"]) or ""
    ).casefold()

    return provider, channel


def provider_channel_match(provider, channel, provider_expectations, channel_expectations):
    return (
        provider is not None
        and channel is not None
        and provider.casefold() in provider_expectations
        and channel.casefold() in channel_expectations
    )


def provider_is_sysmon(provider, channel):
    return provider_channel_match(
        provider,
        channel,
        {"microsoft-windows-sysmon"},
        {"microsoft-windows-sysmon/operational"},
    )


def provider_is_security_auditing(provider, channel):
    return provider_channel_match(
        provider,
        channel,
        {"microsoft-windows-security-auditing"},
        {"security"},
    )


def classify_event(event_id, row, export_type):
    rule_title = row_value(
        row,
        ["RuleTitle", "Rule Title", "Title"],
        ["RuleTitle", "Title"]
    )

    if export_type == "hayabusa" or rule_title:
        return (
            "behavioral_indicator",
            "evtx_detection_reported",
            "direct_event"
        )

    provider, channel = event_source(row)

    if provider_is_sysmon(provider, channel):
        if event_id == 1:
            return "process", "process_created", "direct_event"
        if event_id == 5:
            return "process", "process_terminated", "direct_event"
        if event_id == 8:
            return "process", "thread_created", "direct_event"
        if event_id == 3:
            return (
                "network",
                "network_connection_observed",
                "direct_event"
            )
        if event_id == 22:
            return "network", "dns_query_observed", "direct_event"
        if event_id in {11, 15}:
            return "filesystem", "file_created", "direct_event"
        if event_id in {23, 26}:
            return "filesystem", "file_deleted", "direct_event"
        if event_id == 2:
            return (
                "filesystem",
                "file_creation_time_changed",
                "direct_event"
            )
        if event_id == 12:
            return (
                "registry",
                "registry_key_created_or_deleted",
                "direct_event"
            )
        if event_id == 13:
            return (
                "registry",
                "registry_value_written",
                "direct_event"
            )
        if event_id == 14:
            return (
                "registry",
                "registry_key_renamed",
                "direct_event"
            )

    if (
        provider_is_security_auditing(provider, channel)
        and event_id == 4688
    ):
        return "process", "process_created", "direct_event"

    return "system", "evtx_event_observed", "direct_event"


def build_target(category, row, event_id):
    if category == "process":
        return row_value(
            row,
            ["Image", "NewProcessName", "ProcessName",
             "SourceImage"],
            ["Image", "NewProcessName", "ProcessName"]
        )

    if category == "network":
        host = row_value(
            row,
            ["DestinationHostname", "DestinationIp",
             "DestinationIP", "QueryName"],
            ["DestinationHostname", "DestinationIp",
             "QueryName"]
        )

        port = row_value(
            row,
            ["DestinationPort"],
            ["DestinationPort"]
        )

        if host and port:
            return f"{host}:{port}"

        return host

    if category == "filesystem":
        return row_value(
            row,
            ["TargetFilename", "FileName", "Path"],
            ["TargetFilename", "FileName"]
        )

    if category == "registry":
        return row_value(
            row,
            ["TargetObject", "RegistryKey", "KeyPath"],
            ["TargetObject", "RegistryKey"]
        )

    if category == "behavioral_indicator":
        return row_value(
            row,
            ["RuleTitle", "Details", "Description"],
            ["RuleTitle", "Details"]
        )

    return row_value(
        row,
        ["MapDescription", "Details", "Description",
         "Provider", "Channel"],
        ["Details", "Description"]
    ) or f"EventID {event_id}"


def build_process_name(row):
    value = row_value(
        row,
        ["Image", "NewProcessName", "ProcessName",
         "SourceImage"],
        ["Image", "NewProcessName", "ProcessName"]
    )

    if value is None:
        return None

    return PureWindowsPath(value).name or value


def parse_record(
    row,
    index,
    source_file,
    analysis_id,
    export_type,
    tool_name,
    tool_version,
    locator_prefix
):
    event_id_value = row_value(
        row,
        ["EventID", "EventId", "Event ID", "Id"],
        ["EventID", "EventId"]
    )

    event_id = common.to_int(event_id_value)

    classification = classify_event(
        event_id, row, export_type
    )

    category, action, observation_type = classification

    target = build_target(category, row, event_id)

    if target is None:
        target = (
            row_value(
                row,
                ["MapDescription", "Details", "Provider"],
                ["Details"]
            )
            or "EVTX record"
        )

    timestamp_value = row_value(
        row,
        ["UtcTime", "TimeCreated", "Timestamp",
         "Time", "@timestamp", "EventTime"],
        ["UtcTime", "TimeCreated", "Timestamp"]
    )

    timestamp_utc = common.parse_timestamp_utc(
        timestamp_value, assume_utc=True
    )

    process_id = common.to_int(
        row_value(
            row,
            ["ProcessId", "NewProcessId", "PID",
             "ProcessID"],
            ["ProcessId", "NewProcessId", "PID"]
        )
    )

    parent_process_id = common.to_int(
        row_value(
            row,
            ["ParentProcessId", "ParentProcessID",
             "ParentPID", "Parent PID"],
            ["ParentProcessId", "Parent PID", "ParentPID"]
        )
    )

    provider, channel = event_source(row)

    command_line = row_value(
        row,
        ["CommandLine", "Command Line"],
        ["CommandLine"]
    )

    parent_image = row_value(
        row,
        ["ParentImage", "ParentProcessName"],
        ["ParentImage", "ParentProcessName"]
    )

    parent_command_line = row_value(
        row,
        ["ParentCommandLine"],
        ["ParentCommandLine"]
    )

    target_filename = row_value(
        row,
        ["TargetFilename", "FileName"],
        ["TargetFilename", "FileName"]
    )

    target_object = row_value(
        row,
        ["TargetObject", "RegistryKey"],
        ["TargetObject", "RegistryKey"]
    )

    destination_ip = row_value(
        row,
        ["DestinationIp", "DestinationIP"],
        ["DestinationIp"]
    )

    destination_hostname = row_value(
        row,
        ["DestinationHostname"],
        ["DestinationHostname"]
    )

    destination_port = row_value(
        row,
        ["DestinationPort"],
        ["DestinationPort"]
    )

    query_name = row_value(
        row,
        ["QueryName"],
        ["QueryName"]
    )

    query_results = row_value(
        row,
        ["QueryResults"],
        ["QueryResults"]
    )

    details = {
        "tool": tool_name,
        "tool_version": tool_version,
        "export_type": export_type,
        "event_id": event_id,
        "event_id_raw": event_id_value,
        "classification_basis": {
            "provider": provider or None,
            "channel": channel or None,
            "event_id": event_id,
            "sysmon_provider": provider_is_sysmon(
                provider, channel
            ),
            "security_auditing_provider": (
                provider_is_security_auditing(
                    provider, channel
                )
            )
        },
        "channel": row_value(row, ["Channel", "ChannelName", "LogName"]),
        "provider": row_value(row, ["Provider", "ProviderName"]),
        "computer": row_value(row, ["Computer", "ComputerName"]),
        "user_id": row_value(
            row,
            ["UserId", "UserID", "SubjectUserName",
             "TargetUserName"],
            ["UserId", "SubjectUserName", "TargetUserName"]
        ),
        "record_number": row_value(
            row,
            ["RecordNumber", "EventRecordId", "RecordID"],
            ["RecordNumber", "EventRecordId"]
        ),
        "level": row_value(row, ["Level", "Severity"]),
        "map_description": row_value(
            row, ["MapDescription", "Description"]
        ),
        "command_line": command_line,
        "parent_image": parent_image,
        "parent_command_line": parent_command_line,
        "target_filename": target_filename,
        "target_object": target_object,
        "destination_ip": destination_ip,
        "destination_hostname": destination_hostname,
        "destination_port": destination_port,
        "query_name": query_name,
        "query_results": query_results,
        "hashes": row_value(row, ["Hashes", "Hash"]),
        "rule_title": row_value(
            row, ["RuleTitle", "Rule Title", "Title"]
        ),
        "rule_id": row_value(row, ["RuleID", "RuleId"]),
        "mitre_tags": row_value(
            row, ["MitreTags", "MitreTags", "MitreTactics"]
        ),
        "extra_field_info": row_value(
            row, ["ExtraFieldInfo", "Extra Field Info"]
        ),
        "original_time": timestamp_value,
        "timezone": "source-utc-assumed",
        "run_id": common.extract_run_id(
            " ".join(
                str(value or "")
                for value in [
                    target,
                    command_line,
                    target_filename,
                    target_object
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
        event_id=f"EVTX-{index:04d}",
        analysis_id=analysis_id,
        category=category,
        action=action,
        target=target,
        observation_type=observation_type,
        source_file=source_file,
        source_locator=f"{locator_prefix} {index}",
        details=details,
        timestamp_utc=timestamp_utc,
        relative_time_ms=None,
        process_name=build_process_name(row),
        process_id=process_id,
        parent_process_id=parent_process_id,
        feature_ids=[]
    )


def parse_csv_file(
    file_path, case_root, analysis_id, tool_version
):
    fieldnames, records = common.read_csv_records(file_path)

    if not looks_like_evtx(fieldnames):
        return []

    export_type = detect_export_type(fieldnames)

    tool_name = {
        "hayabusa": "Hayabusa",
        "evtxecmd": "EvtxECmd",
        "sysmon_csv": "Windows Event Export",
        "security_4688": "Windows Event Export",
        "generic_evtx": "Windows Event Export"
    }.get(export_type, "Windows Event Export")

    source_file = common.source_relative(case_root, file_path)

    events = []

    for line_number, row in records:
        events.append(
            parse_record(
                row,
                line_number,
                source_file,
                analysis_id,
                export_type,
                tool_name,
                tool_version,
                "row"
            )
        )

    return events


def parse_json_file(
    file_path, case_root, analysis_id, tool_version
):
    try:
        records = common.read_json_records(file_path)
    except (OSError, ValueError, json.JSONDecodeError):
        return []

    if not records:
        return []

    fieldnames = list(records[0].keys()) if isinstance(
        records[0], dict
    ) else []

    if not looks_like_evtx(fieldnames):
        return []

    export_type = detect_export_type(fieldnames)

    tool_name = {
        "hayabusa": "Hayabusa",
        "evtxecmd": "EvtxECmd",
        "sysmon_csv": "Windows Event Export",
        "security_4688": "Windows Event Export",
        "generic_evtx": "Windows Event Export"
    }.get(export_type, "Windows Event Export")

    source_file = common.source_relative(case_root, file_path)

    events = []

    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            continue

        events.append(
            parse_record(
                record,
                index,
                source_file,
                analysis_id,
                export_type,
                tool_name,
                tool_version,
                "record"
            )
        )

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
        metadata, "EvtxECmd"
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

    return events


def main():
    case_root = common.CASES_ROOT / "custom"

    events = parse_all(case_root)

    common.write_intermediate(
        "evtx_events.json", events
    )

    print("=" * 65)
    print("ForensicGap - EVTX Parser")
    print("=" * 65)
    print(f"Extracted records: {len(events)}")


if __name__ == "__main__":
    main()