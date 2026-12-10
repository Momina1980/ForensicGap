
import re

from endpoint_parser.parsers import common


TOOL = "Registry Explorer / RECmd"

ANALYSIS_ID = "CUSTOM_ENDPOINT_001"

SOURCE_DIRECTORIES = ["raw/registry", "exports"]


def looks_like_registry(fieldnames):
    headers = common.header_set(fieldnames)

    has_key = (
        "keypath" in headers
        or "key path" in headers
        or "registrykey" in headers
    )

    has_value = (
        "valuename" in headers
        or "value name" in headers
        or "valuedata" in headers
        or "value data" in headers
        or "lastwritetimestamp" in headers
        or "last write time" in headers
    )

    if has_key and has_value:
        return True

    return bool(
        "hivepath" in headers
        and has_key
    )


def build_target(key_path, value_name):
    key_path = common.clean(key_path)

    value_name = common.clean(value_name)

    if key_path and value_name:
        return (
            key_path.rstrip("\\")
            + "\\"
            + value_name
        )

    return key_path or value_name


def classify_action(row, value_name):
    operation = common.get_value(
        row,
        ["Operation", "Action", "ChangeType",
         "EventType"]
    )

    normalized = str(operation or "").casefold()

    if "delete" in normalized:
        if value_name:
            return "registry_value_deleted"

        return "registry_key_deleted"

    if "rename" in normalized:
        return "registry_key_renamed"

    if "create" in normalized:
        return "registry_key_created"

    if any(
        token in normalized
        for token in ["set", "write", "update"]
    ):
        return "registry_value_written"

    if value_name:
        return "registry_value_observed"

    return "registry_key_observed"


def unescape_reg_string(value):
    return re.sub(r"\\(.)", r"\1", value)


def parse_reg_data(raw_value):
    raw_value = raw_value.strip()

    if (
        len(raw_value) >= 2
        and raw_value.startswith('"')
        and raw_value.endswith('"')
    ):
        return "REG_SZ", unescape_reg_string(raw_value[1:-1])

    lowered = raw_value.casefold()

    if lowered.startswith("dword:"):
        hex_value = raw_value.split(":", 1)[1].strip()

        try:
            number = int(hex_value, 16)
        except ValueError:
            return "REG_DWORD", raw_value

        return "REG_DWORD", str(number)

    if lowered.startswith("hex(b):"):
        return "REG_QWORD", raw_value

    if lowered.startswith("hex(2):"):
        return "REG_EXPAND_SZ", raw_value

    if lowered.startswith("hex(7):"):
        return "REG_MULTI_SZ", raw_value

    if lowered.startswith("hex:"):
        return "REG_BINARY", raw_value

    if raw_value == "-":
        return "REG_SZ", ""

    return "REG_SZ", raw_value


def reg_hive(key_path):
    text = common.clean(key_path)

    if text is None:
        return None

    return text.strip("\\").split("\\", 1)[0]


def make_reg_key_event(
    key_path, line_number, source_file, analysis_id,
    tool_version, deleted=False
):
    details = {
        "tool": TOOL,
        "tool_version": tool_version,
        "source_format": "reg",
        "hive": reg_hive(key_path),
        "key_path": key_path,
        "value_name": None,
        "value_type": None,
        "value_data": None,
        "key_last_write": None,
        "key_last_write_utc": None,
        "operation": "delete" if deleted else "key declaration",
        "description": None,
        "original_time": None,
        "timezone": "unknown",
        "run_id": common.extract_run_id(key_path),
        "raw_line": None,
        "raw_record": {
            "key_path": key_path
        }
    }

    return common.make_event(
        event_id="REG-0001",
        analysis_id=analysis_id,
        category="registry",
        action=(
            "registry_key_deleted"
            if deleted
            else "registry_key_observed"
        ),
        target=key_path,
        observation_type="artifact_metadata",
        source_file=source_file,
        source_locator=f"line {line_number}",
        details=details,
        timestamp_utc=None,
        relative_time_ms=None,
        process_name=None,
        process_id=None,
        parent_process_id=None,
        feature_ids=[]
    )


def parse_reg_file(
    file_path, case_root, analysis_id, tool_version
):
    source_file = common.source_relative(case_root, file_path)

    text = common.safe_read_text(file_path)

    value_pattern = re.compile(
        r'^(?P<name>"(?:[^"\\]|\\.)*"|@)'
        r'\s*=\s*(?P<data>.*)$'
    )

    events = []
    current_key = None
    current_key_line = None
    current_key_has_values = False
    index = 0

    def finalize_current_key():
        nonlocal current_key
        nonlocal current_key_line
        nonlocal current_key_has_values

        if (
            current_key
            and not current_key_has_values
        ):
            events.append(
                make_reg_key_event(
                    current_key,
                    current_key_line,
                    source_file,
                    analysis_id,
                    tool_version
                )
            )

        current_key = None
        current_key_line = None
        current_key_has_values = False

    for line_number, line in enumerate(
        text.splitlines(), start=1
    ):
        stripped = line.strip()

        if not stripped or stripped.startswith(";"):
            continue

        lowered = stripped.casefold()

        if (
            lowered.startswith("windows registry editor")
            or lowered.startswith("regedit")
        ):
            continue

        if stripped.startswith("["):
            finalize_current_key()

            end = stripped.find("]")

            key_text = (
                stripped[1:end]
                if end != -1
                else stripped[1:]
            ).strip()

            deleted = key_text.startswith("-")

            if deleted:
                key_text = key_text[1:].strip()

            if not key_text:
                continue

            if deleted:
                events.append(
                    make_reg_key_event(
                        key_text,
                        line_number,
                        source_file,
                        analysis_id,
                        tool_version,
                        deleted=True
                    )
                )
                continue

            current_key = key_text
            current_key_line = line_number
            current_key_has_values = False
            continue

        if current_key is None:
            continue

        match = value_pattern.match(stripped)

        if not match:
            continue

        name_token = match.group("name")

        if name_token == "@":
            value_name = "(Default)"
        else:
            value_name = unescape_reg_string(
                name_token[1:-1]
            )

        value_type, value_data = parse_reg_data(
            match.group("data")
        )

        target = build_target(current_key, value_name)

        if target is None:
            continue

        index += 1

        details = {
            "tool": TOOL,
            "tool_version": tool_version,
            "source_format": "reg",
            "hive": reg_hive(current_key),
            "key_path": current_key,
            "value_name": value_name,
            "value_type": value_type,
            "value_data": value_data,
            "key_last_write": None,
            "key_last_write_utc": None,
            "operation": "observed",
            "description": None,
            "original_time": None,
            "timezone": "unknown",
            "run_id": common.extract_run_id(
                " ".join(
                    str(value or "")
                    for value in [
                        current_key,
                        value_name,
                        value_data
                    ]
                )
            ),
            "raw_line": stripped,
            "raw_record": {
                "key_path": current_key,
                "value_name": value_name,
                "value_data": value_data
            }
        }

        events.append(
            common.make_event(
                event_id=f"REG-{index:04d}",
                analysis_id=analysis_id,
                category="registry",
                action="registry_value_observed",
                target=target,
                observation_type="artifact_metadata",
                source_file=source_file,
                source_locator=f"line {line_number}",
                details=details,
                timestamp_utc=None,
                relative_time_ms=None,
                process_name=None,
                process_id=None,
                parent_process_id=None,
                feature_ids=[]
            )
        )

        current_key_has_values = True

    finalize_current_key()

    return events


def parse_file(file_path, case_root, analysis_id, tool_version):
    if file_path.suffix.casefold() == ".reg":
        return parse_reg_file(
            file_path, case_root, analysis_id, tool_version
        )

    if file_path.suffix.casefold() == ".hiv":
        return []

    fieldnames, records = common.read_csv_records(file_path)

    if not looks_like_registry(fieldnames):
        return []

    source_file = common.source_relative(case_root, file_path)

    events = []

    for index, (line_number, row) in enumerate(records, start=1):
        key_path = common.get_value(
            row,
            ["KeyPath", "Key Path", "RegistryKey",
             "Registry Key", "Key"]
        )

        value_name = common.get_value(
            row,
            ["ValueName", "Value Name", "Name"]
        )

        target = build_target(key_path, value_name)

        if target is None:
            continue

        timestamp_value = common.get_value(
            row,
            ["LastWriteTimestamp", "LastWriteTime",
             "Last Write Time", "LastWrite",
             "TimeStamp", "Timestamp"]
        )

        timestamp_utc = common.parse_timestamp_utc(
            timestamp_value, assume_utc=True
        )

        details = {
            "tool": TOOL,
            "tool_version": tool_version,
            "hive": common.get_value(
                row,
                ["HivePath", "Hive Path", "Hive",
                 "HiveType", "Source"]
            ),
            "key_path": key_path,
            "value_name": value_name,
            "value_type": common.get_value(
                row,
                ["ValueType", "Value Type", "Type"]
            ),
            "value_data": common.get_value(
                row,
                ["ValueData", "Value Data", "Data"]
            ),
            "key_last_write": timestamp_value,
            "key_last_write_utc": timestamp_utc,
            "operation": common.get_value(
                row,
                ["Operation", "Action", "ChangeType",
                 "EventType"]
            ),
            "description": common.get_value(
                row, ["Description", "Comment"]
            ),
            "original_time": timestamp_value,
            "timezone": "source-utc-assumed",
            "run_id": common.extract_run_id(
                " ".join(
                    str(value or "")
                    for value in [
                        key_path,
                        value_name,
                        common.get_value(
                            row, ["ValueData", "Data"]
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

        events.append(
            common.make_event(
                event_id=f"REG-{index:04d}",
                analysis_id=analysis_id,
                category="registry",
                action=classify_action(row, value_name),
                target=target,
                observation_type="artifact_metadata",
                source_file=source_file,
                source_locator=f"row {line_number}",
                details=details,
                timestamp_utc=timestamp_utc,
                relative_time_ms=None,
                process_name=None,
                process_id=None,
                parent_process_id=None,
                feature_ids=[]
            )
        )

    return events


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
                patterns=("*.csv", "*.reg")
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

    return common.assign_event_ids(events, "REG-")


def main():
    case_root = common.CASES_ROOT / "custom"

    events = parse_all(case_root)

    common.write_intermediate(
        "registry_events.json", events
    )

    print("=" * 65)
    print("ForensicGap - Registry Parser")
    print("=" * 65)
    print(f"Extracted records: {len(events)}")


if __name__ == "__main__":
    main()
