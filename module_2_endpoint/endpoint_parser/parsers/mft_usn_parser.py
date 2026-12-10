
import re
from pathlib import PureWindowsPath

from endpoint_parser.parsers import common


TOOL = "MFTECmd"

ANALYSIS_ID = "CUSTOM_ENDPOINT_001"

SOURCE_DIRECTORIES = ["raw/filesystem", "exports"]


def looks_like_mft(fieldnames):
    headers = common.header_set(fieldnames)

    if (
        "applicationname" in headers
        and "sha1" in headers
        and "fullpath" in headers
    ):
        return False

    if (
        "updatereasons" in headers
        or "usnrecordtype" in headers
        or "usn" in headers
    ):
        return True

    return bool(
        (
            "entrynumber" in headers
            or "entry number" in headers
        )
        and (
            "fullpath" in headers
            or "filename" in headers
            or "parentpath" in headers
        )
    )


def parse_bool(value):
    text = common.clean(value)

    if text is None:
        return None

    normalized = text.casefold()

    if normalized in {"true", "1", "yes", "y", "in use"}:
        return True

    if normalized in {
        "false", "0", "no", "n", "not in use"
    }:
        return False

    return None


def split_reasons(value):
    text = common.clean(value)

    if text is None:
        return []

    return [
        part.strip()
        for part in re.split(r"[,;|]", text)
        if part.strip()
    ]


def usn_action(reasons):
    text = " ".join(reasons).casefold()

    if "filecreate" in text:
        return "file_created"

    if "filedelete" in text:
        return "file_deleted"

    if "rename" in text:
        return "file_renamed"

    if any(
        token in text
        for token in [
            "dataextend", "dataoverwrite",
            "datatruncation", "data"
        ]
    ):
        return "file_written"

    if any(
        token in text
        for token in [
            "basicinfochange", "securitychange",
            "eainfochange", "reparsepointchange"
        ]
    ):
        return "file_metadata_changed"

    return "usn_change_observed"


def build_target(row, record_type):
    full_path = common.get_value(
        row, ["FullPath", "Full Path", "Path"]
    )

    if full_path:
        return full_path

    parent_path = common.get_value(
        row, ["ParentPath", "Parent Path"]
    )

    file_name = common.get_value(
        row,
        ["FileName", "File Name", "Name"]
    )

    if parent_path and file_name:
        return str(
            PureWindowsPath(parent_path)
            / file_name
        )

    return file_name


def parse_file(file_path, case_root, analysis_id, tool_version):
    fieldnames, records = common.read_csv_records(file_path)

    if not looks_like_mft(fieldnames):
        return []

    headers = common.header_set(fieldnames)

    record_type = (
        "usn"
        if (
            "updatereasons" in headers
            or "usnrecordtype" in headers
            or "usn" in headers
        )
        else "mft"
    )

    source_file = common.source_relative(case_root, file_path)

    events = []

    for index, (line_number, row) in enumerate(records, start=1):
        target = build_target(row, record_type)

        if target is None:
            continue

        file_name = common.get_value(
            row,
            ["FileName", "File Name", "Name"]
        ) or PureWindowsPath(target).name

        reasons = split_reasons(
            common.get_value(
                row,
                ["UpdateReasons", "Update Reasons",
                 "Reason", "Reasons"]
            )
        )

        if record_type == "usn":
            action = usn_action(reasons)
        else:
            action = "file_record_observed"

        if record_type == "usn":
            timestamp_candidates = [
                common.get_value(
                    row,
                    ["TimeStamp", "Timestamp",
                     "UpdateTimestamp", "Update TimeStamp",
                     "EventTime"]
                ),
                common.get_value(
                    row,
                    ["LastModified0x10", "LastModified0x30",
                     "LastModified"]
                ),
                common.get_value(
                    row,
                    ["Created0x10", "Created0x30", "Created"]
                ),
                common.get_value(
                    row,
                    ["LastAccess0x10", "LastAccess0x30",
                     "LastAccess"]
                ),
                common.get_value(
                    row,
                    ["Changed0x10", "Changed0x30", "Changed"]
                )
            ]
        else:
            timestamp_candidates = [
                common.get_value(
                    row,
                    ["LastModified0x10", "LastModified0x30",
                     "LastModified", "TimeStamp",
                     "Timestamp"]
                ),
                common.get_value(
                    row,
                    ["Created0x10", "Created0x30", "Created"]
                ),
                common.get_value(
                    row,
                    ["LastAccess0x10", "LastAccess0x30",
                     "LastAccess"]
                ),
                common.get_value(
                    row,
                    ["Changed0x10", "Changed0x30", "Changed"]
                )
            ]

        timestamp_value = next(
            (
                value
                for value in timestamp_candidates
                if value is not None
            ),
            None
        )

        timestamp_utc = common.parse_timestamp_utc(
            timestamp_value, assume_utc=True
        )

        details = {
            "tool": TOOL,
            "tool_version": tool_version,
            "record_type": record_type,
            "file_name": file_name,
            "extension": common.get_value(
                row, ["Extension", "FileExtension"]
            ),
            "file_size_bytes": common.to_int(
                common.get_value(
                    row, ["FileSize", "File Size", "Size"]
                )
            ),
            "in_use": parse_bool(
                common.get_value(row, ["InUse", "In Use"])
            ),
            "flags": common.get_value(
                row, ["Flags", "FileAttributes"]
            ),
            "entry_number": common.to_int(
                common.get_value(
                    row,
                    ["EntryNumber", "Entry Number"]
                )
            ),
            "sequence_number": common.to_int(
                common.get_value(
                    row, ["SequenceNumber", "Sequence Number"]
                )
            ),
            "parent_entry_number": common.to_int(
                common.get_value(
                    row,
                    ["ParentEntryNumber",
                     "Parent Entry Number"]
                )
            ),
            "parent_path": common.get_value(
                row, ["ParentPath", "Parent Path"]
            ),
            "last_modified": common.get_value(
                row,
                ["LastModified0x10", "LastModified0x30",
                 "LastModified"]
            ),
            "created": common.get_value(
                row,
                ["Created0x10", "Created0x30", "Created"]
            ),
            "last_access": common.get_value(
                row,
                ["LastAccess0x10", "LastAccess0x30",
                 "LastAccess"]
            ),
            "changed": common.get_value(
                row,
                ["Changed0x10", "Changed0x30", "Changed"]
            ),
            "usn_record_number": common.to_int(
                common.get_value(
                    row, ["RecordNumber", "Record Number"]
                )
            ),
            "usn_record_type": common.get_value(
                row, ["RecordType", "Record Type"]
            ),
            "update_sequence_number": common.to_int(
                common.get_value(
                    row,
                    ["UpdateSequenceNumber",
                     "Update Sequence Number"]
                )
            ),
            "update_reasons": reasons,
            "source_info": common.get_value(
                row, ["SourceInfo", "Source Info"]
            ),
            "security_id": common.get_value(
                row, ["SecurityId", "Security ID"]
            ),
            "original_time": timestamp_value,
            "timezone": "source-utc-assumed",
            "run_id": common.extract_run_id(
                " ".join(
                    str(value or "")
                    for value in [
                        target,
                        common.get_value(
                            row,
                            ["ParentPath", "Parent Path"]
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
                event_id=f"MFT-{index:04d}",
                analysis_id=analysis_id,
                category="filesystem",
                action=action,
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
            common.list_files(case_root / relative)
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

    return common.assign_event_ids(events, "MFT-")


def main():
    case_root = common.CASES_ROOT / "custom"

    events = parse_all(case_root)

    common.write_intermediate(
        "mft_usn_events.json", events
    )

    print("=" * 65)
    print("ForensicGap - MFT/USN Parser")
    print("=" * 65)
    print(f"Extracted records: {len(events)}")


if __name__ == "__main__":
    main()
