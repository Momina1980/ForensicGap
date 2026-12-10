
from pathlib import PureWindowsPath

from endpoint_parser.parsers import common


PREFETCH_TOOL = "PECmd"

AMCACHE_TOOL = "AmcacheParser"

SHIMCACHE_TOOL = "AppCompatCacheParser"

ANALYSIS_ID = "CUSTOM_ENDPOINT_001"

SOURCE_DIRECTORIES = ["raw/filesystem", "exports"]


def looks_like_prefetch(fieldnames):
    headers = common.header_set(fieldnames)

    return bool(
        "executablename" in headers
        and (
            "lastrun" in headers
            or "runcount" in headers
            or "previousrun0" in headers
        )
    )


def looks_like_amcache(fieldnames):
    headers = common.header_set(fieldnames)

    if "entrytype" in headers and (
        "programid" in headers
        or "fullpath" in headers
        or "sha1" in headers
    ):
        return True

    if (
        "applicationname" in headers
        and "programid" in headers
        and "fullpath" in headers
        and "sha1" in headers
    ):
        return True

    return bool(
        "amcache" in headers
        and (
            "sha1" in headers
            or "sha256" in headers
        )
    )


def looks_like_shimcache(fieldnames):
    headers = common.header_set(fieldnames)

    has_app = (
        "appname" in headers
        or "app name" in headers
        or "apppath" in headers
        or "app path" in headers
    )

    has_time = bool({
        "lastmodified", "last modified",
        "lastupdate", "last update",
        "lastmodifiedtime", "last modified time"
    } & headers)

    return bool(has_app and has_time)


def parse_flag(value):
    text = common.clean(value)

    if text is None:
        return None

    normalized = text.casefold()

    if normalized in {"true", "1", "yes", "y"}:
        return True

    if normalized in {"false", "0", "no", "n"}:
        return False

    return None


def previous_run_values(row):
    values = []

    for index in range(0, 20):
        value = common.get_value(
            row,
            [
                f"PreviousRun{index}",
                f"Previous Run {index}",
                f"PreviousRun{index}Time"
            ]
        )

        if value is not None:
            values.append(value)

    return values


def parse_prefetch_file(
    file_path, case_root, analysis_id, tool_version
):
    fieldnames, records = common.read_csv_records(file_path)

    if not looks_like_prefetch(fieldnames):
        return []

    source_file = common.source_relative(case_root, file_path)

    events = []

    for index, (line_number, row) in enumerate(records, start=1):
        executable_name = common.get_value(
            row,
            ["ExecutableName", "Executable Name", "Name"]
        )

        source_name = common.get_value(
            row,
            ["SourceFilename", "Source File Name", "SourceFile"]
        )

        target = (
            executable_name
            or common.get_value(
                row, ["FullPath", "Full Path", "Path"]
            )
            or source_name
        )

        if target is None:
            continue

        process_name = (
            executable_name
            or PureWindowsPath(target).name
        )

        timestamp_value = common.get_value(
            row,
            ["LastRun", "Last Run", "LastRunTime",
             "Last Execution Time"]
        )

        timestamp_utc = common.parse_timestamp_utc(
            timestamp_value, assume_utc=True
        )

        details = {
            "tool": PREFETCH_TOOL,
            "tool_version": tool_version,
            "source_filename": source_name,
            "executable_name": executable_name,
            "run_count": common.to_int(
                common.get_value(
                    row, ["RunCount", "Run Count"]
                )
            ),
            "last_run": timestamp_value,
            "previous_run_times": previous_run_values(row),
            "hash": common.get_value(
                row, ["Hash", "SHA1", "SHA256"]
            ),
            "size_bytes": common.to_int(
                common.get_value(
                    row, ["Size", "FileSize"]
                )
            ),
            "version": common.get_value(
                row, ["Version", "FileVersion"]
            ),
            "company_name": common.get_value(
                row, ["CompanyName", "Company"]
            ),
            "file_description": common.get_value(
                row, ["FileDescription", "Description"]
            ),
            "product_name": common.get_value(
                row, ["ProductName", "Product"]
            ),
            "parsed": common.get_value(row, ["Parsed"]),
            "execution_evidence": "prefetch_last_run_time",
            "presence_only": False,
            "original_time": timestamp_value,
            "timezone": "source-utc-assumed",
            "run_id": common.extract_run_id(
                " ".join(
                    str(value or "")
                    for value in [
                        target,
                        source_name,
                        common.get_value(
                            row,
                            ["Directories", "FilesLoaded"]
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
                event_id=f"PF-{index:04d}",
                analysis_id=analysis_id,
                category="process",
                action="prefetch_execution_observed",
                target=target,
                observation_type="artifact_metadata",
                source_file=source_file,
                source_locator=f"row {line_number}",
                details=details,
                timestamp_utc=timestamp_utc,
                relative_time_ms=None,
                process_name=process_name,
                process_id=None,
                parent_process_id=None,
                feature_ids=[]
            )
        )

    return events


def parse_amcache_file(
    file_path, case_root, analysis_id, tool_version
):
    fieldnames, records = common.read_csv_records(file_path)

    if not looks_like_amcache(fieldnames):
        return []

    source_file = common.source_relative(case_root, file_path)

    events = []

    for index, (line_number, row) in enumerate(records, start=1):
        full_path = common.get_value(
            row, ["FullPath", "Full Path", "Path"]
        )

        name = common.get_value(
            row, ["Name", "FileName", "File Name"]
        )

        program_id = common.get_value(
            row, ["ProgramId", "Program ID"]
        )

        target = full_path or name or program_id

        if target is None:
            continue

        process_name = name or PureWindowsPath(
            full_path or target
        ).name

        details = {
            "tool": AMCACHE_TOOL,
            "tool_version": tool_version,
            "entry_type": common.get_value(
                row, ["EntryType", "Entry Type"]
            ),
            "entry_id": common.get_value(
                row, ["EntryId", "Entry ID"]
            ),
            "program_id": program_id,
            "file_id": common.get_value(
                row, ["FileId", "File ID"]
            ),
            "sha1": common.get_value(row, ["SHA1", "Sha1"]),
            "sha256": common.get_value(
                row, ["SHA256", "Sha256"]
            ),
            "md5": common.get_value(row, ["MD5", "Md5"]),
            "full_path": full_path,
            "name": name,
            "version": common.get_value(
                row, ["Version", "FileVersion"]
            ),
            "product_name": common.get_value(
                row, ["ProductName", "Product"]
            ),
            "company_name": common.get_value(
                row, ["CompanyName", "Company"]
            ),
            "file_description": common.get_value(
                row, ["FileDescription", "Description"]
            ),
            "link_date": common.get_value(
                row, ["LinkDate", "Link Date"]
            ),
            "compile_time": common.get_value(
                row, ["CompileTime", "Compile Time"]
            ),
            "source_filename": common.get_value(
                row,
                ["SourceFilename", "Source File Name"]
            ),
            "presence_only": True,
            "execution_proof": False,
            "note": "AmCache proves presence, not execution",
            "timezone": "source-utc-assumed",
            "run_id": common.extract_run_id(
                " ".join(
                    str(value or "")
                    for value in [
                        target,
                        full_path,
                        name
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
                event_id=f"AMC-{index:04d}",
                analysis_id=analysis_id,
                category="system",
                action="amcache_entry_observed",
                target=target,
                observation_type="artifact_metadata",
                source_file=source_file,
                source_locator=f"row {line_number}",
                details=details,
                timestamp_utc=None,
                relative_time_ms=None,
                process_name=process_name,
                process_id=None,
                parent_process_id=None,
                feature_ids=[]
            )
        )

    return events


def parse_shimcache_file(
    file_path, case_root, analysis_id, tool_version
):
    fieldnames, records = common.read_csv_records(file_path)

    if not looks_like_shimcache(fieldnames):
        return []

    source_file = common.source_relative(case_root, file_path)

    events = []

    for index, (line_number, row) in enumerate(records, start=1):
        app_name = common.get_value(
            row, ["AppName", "App Name", "Name"]
        )

        app_path = common.get_value(
            row,
            ["AppPath", "App Path", "FullPath",
             "Full Path", "Path"]
        )

        target = app_path or app_name

        if target is None:
            continue

        last_modified = common.get_value(
            row,
            ["LastModified", "Last Modified",
             "LastModifiedTime", "Last Modified Time"]
        )

        last_update = common.get_value(
            row,
            ["LastUpdate", "Last Update",
             "LastUpdateTime", "Last Update Time"]
        )

        timestamp_value = last_update or last_modified

        timestamp_utc = common.parse_timestamp_utc(
            timestamp_value, assume_utc=True
        )

        details = {
            "tool": SHIMCACHE_TOOL,
            "tool_version": tool_version,
            "source_format": "shimcache",
            "app_name": app_name,
            "app_path": app_path,
            "last_modified": last_modified,
            "last_update": last_update,
            "executed": parse_flag(
                common.get_value(
                    row,
                    ["Executed", "ExecutionFlag",
                     "Execution Flag"]
                )
            ),
            "presence_only": True,
            "execution_proof": False,
            "note": (
                "ShimCache presence is not definitive "
                "execution proof"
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
                        app_name,
                        app_path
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
                event_id=f"SHIM-{index:04d}",
                analysis_id=analysis_id,
                category="system",
                action="shimcache_entry_observed",
                target=target,
                observation_type="artifact_metadata",
                source_file=source_file,
                source_locator=f"row {line_number}",
                details=details,
                timestamp_utc=timestamp_utc,
                relative_time_ms=None,
                process_name=app_name,
                process_id=None,
                parent_process_id=None,
                feature_ids=[]
            )
        )

    return events


def parse_file(file_path, case_root, analysis_id, tool_version):
    if file_path.suffix.casefold() != ".csv":
        return []

    prefetch = parse_prefetch_file(
        file_path, case_root, analysis_id, tool_version
    )

    if prefetch:
        return prefetch

    amcache = parse_amcache_file(
        file_path, case_root, analysis_id, tool_version
    )

    if amcache:
        return amcache

    return parse_shimcache_file(
        file_path, case_root, analysis_id, tool_version
    )


def parse_all(case_root, analysis_id=ANALYSIS_ID):
    metadata = common.load_case_metadata(case_root)

    files = []

    for relative in SOURCE_DIRECTORIES:
        files.extend(
            common.list_files(
                case_root / relative,
                patterns=("*.csv",)
            )
        )

    events = []

    for file_path in common.dedupe_files(files):
        fieldnames, _ = common.read_csv_records(file_path)

        if looks_like_prefetch(fieldnames):
            tool_version = common.get_tool_version(
                metadata, PREFETCH_TOOL
            )
        elif looks_like_amcache(fieldnames):
            tool_version = common.get_tool_version(
                metadata, AMCACHE_TOOL
            )
        elif looks_like_shimcache(fieldnames):
            tool_version = common.get_tool_version(
                metadata, SHIMCACHE_TOOL
            )
        else:
            continue

        events.extend(
            parse_file(
                file_path,
                case_root,
                analysis_id,
                tool_version
            )
        )

    return common.assign_event_ids(events, "PREF-")


def main():
    case_root = common.CASES_ROOT / "custom"

    events = parse_all(case_root)

    common.write_intermediate(
        "prefetch_amcache_events.json", events
    )

    print("=" * 65)
    print("ForensicGap - Prefetch/Amcache Parser")
    print("=" * 65)
    print(f"Extracted records: {len(events)}")


if __name__ == "__main__":
    main()
