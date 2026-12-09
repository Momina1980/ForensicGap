
from pathlib import Path, PureWindowsPath

from endpoint_parser.parsers import common


TOOL = "Autopsy / FTK Imager"

ANALYSIS_ID = "SYS_ENDPOINT_001"

SOURCE_DIRECTORIES = [
    "raw/browser",
    "raw/filesystem",
    "exports"
]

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


def looks_like_download_history(fieldnames):
    headers = common.header_set(fieldnames)

    if "url" not in headers:
        return False

    if {
        "visit count", "visit time",
        "last visit time", "last visit date"
    } & headers:
        return False

    return bool({
        "download path",
        "downloadpath",
        "saved path",
        "savedpath",
        "destination",
        "download",
        "path",
        "file name",
        "filename"
    } & headers)


def looks_like_hosts_csv(fieldnames, filename):
    headers = common.header_set(fieldnames)

    if "hosts" in filename.casefold():
        return True

    if "hosts" in headers:
        return True

    return bool(
        "ip" in headers
        and (
            "hostname" in headers
            or "host name" in headers
            or "hostnames" in headers
        )
    )


def looks_like_sample_identity(fieldnames, filename):
    headers = common.header_set(fieldnames)

    if (
        "sample_identity" in filename.casefold()
        or "identity" in filename.casefold()
    ):
        return bool({"sha256", "sha1", "md5"} & headers)

    has_sha256 = "sha256" in headers

    has_verification = bool({
        "verified",
        "verification_status",
        "verification status",
        "status"
    } & headers)

    return bool(has_sha256 and has_verification)


def is_hosts_text(header, file_path):
    name = file_path.name.casefold()

    if name in {"hosts", "hosts.txt"}:
        return True

    if "hosts" in name and file_path.suffix.casefold() == ".txt":
        return True

    return False


def parse_browser_row(
    row, line_number, source_file, analysis_id,
    tool_version, export_type="browser_history"
):
    url = common.get_value(row, ["URL", "Url"])

    if url is None:
        value = common.get_value(row, ["Value"])
        name = common.get_value(row, ["Name"])

        if (
            value
            and name
            and "url" in name.casefold()
        ):
            url = value

    if url is None:
        return None

    timestamp_value = common.get_value(row, TIME_ALIASES)

    details = {
        "tool": TOOL,
        "tool_version": tool_version,
        "export_type": export_type,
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
        "raw_record": {
            key: value
            for key, value in row.items()
            if common.clean(value) is not None
        }
    }

    return common.make_event(
        event_id=f"C2EXP-{line_number:04d}",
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


def parse_download_row(
    row, line_number, source_file, analysis_id,
    tool_version
):
    url = common.get_value(
        row, ["URL", "Url", "Source URL"]
    )

    saved_path = common.get_value(
        row,
        ["Download Path", "DownloadPath",
         "Saved Path", "SavedPath",
         "Destination", "Path", "File Name",
         "FileName"]
    )

    target = url or saved_path

    if target is None:
        return None

    timestamp_value = common.get_value(row, TIME_ALIASES)

    details = {
        "tool": TOOL,
        "tool_version": tool_version,
        "export_type": "download_history",
        "url": url,
        "saved_path": saved_path,
        "file_name": (
            common.get_value(
                row, ["File Name", "FileName", "Name"]
            )
            or (
                PureWindowsPath(saved_path).name
                if saved_path
                else None
            )
        ),
        "size_bytes": common.to_int(
            common.get_value(
                row, ["Size", "SizeBytes", "File Size"]
            )
        ),
        "browser": common.get_value(
            row,
            ["Web Browser", "Browser",
             "Program Name", "Program"]
        ),
        "user": common.get_value(
            row, ["User", "Username", "User Name"]
        ),
        "original_time": timestamp_value,
        "timezone": "source-utc-assumed",
        "raw_record": {
            key: value
            for key, value in row.items()
            if common.clean(value) is not None
        }
    }

    return common.make_event(
        event_id=f"C2EXP-{line_number:04d}",
        analysis_id=analysis_id,
        category="network",
        action="download_history_observed",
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


def parse_hosts_row(
    row, line_number, source_file, analysis_id,
    tool_version
):
    ip = common.get_value(
        row, ["IP", "IP Address", "Address", "IPv4"]
    )

    hostname = common.get_value(
        row,
        ["Hostname", "Host Name", "Hostnames",
         "Host", "Name"]
    )

    raw_line = common.get_value(
        row, ["Line", "Content", "Entry", "Record"]
    )

    target = (
        raw_line
        or (
            f"{ip} {hostname}"
            if ip and hostname
            else hostname or ip
        )
    )

    if target is None:
        return None

    details = {
        "tool": TOOL,
        "tool_version": tool_version,
        "export_type": "hosts_file_csv",
        "hosts_path": common.get_value(
            row,
            ["Path", "Hosts Path", "File Path", "Source"]
        ),
        "ip": ip,
        "hostname": hostname,
        "raw_line": raw_line,
        "raw_record": {
            key: value
            for key, value in row.items()
            if common.clean(value) is not None
        }
    }

    return common.make_event(
        event_id=f"C2EXP-{line_number:04d}",
        analysis_id=analysis_id,
        category="network",
        action="hosts_file_entry_observed",
        target=target,
        observation_type="artifact_metadata",
        source_file=source_file,
        source_locator=f"row {line_number}",
        details=details,
        timestamp_utc=None,
        relative_time_ms=None,
        process_name=None,
        process_id=None,
        parent_process_id=None,
        feature_ids=[]
    )


def parse_sample_identity_row(
    row, line_number, source_file, analysis_id,
    tool_version
):
    name = common.get_value(
        row, ["Name", "FileName", "Sample Name"]
    )

    path = common.get_value(
        row,
        ["Path", "FullPath", "Full Path",
         "Source", "Source Path"]
    )

    sha256 = common.get_value(
        row, ["SHA256", "Sha256", "sha256"]
    )

    sha1 = common.get_value(
        row, ["SHA1", "Sha1", "sha1"]
    )

    md5 = common.get_value(
        row, ["MD5", "Md5", "md5"]
    )

    target = path or name or sha256

    if target is None:
        return None

    verification_status = common.get_value(
        row,
        ["VerificationStatus", "Verification Status",
         "Status"]
    )

    verified_value = common.get_value(
        row,
        ["Verified", "SHA256 Verified",
         "Hash Verified"]
    )

    verified = None

    if verified_value is not None:
        verified = verified_value.casefold() in {
            "true", "yes", "1", "verified"
        }

    details = {
        "tool": TOOL,
        "tool_version": tool_version,
        "export_type": "sample_identity",
        "name": name,
        "path": path,
        "sha256": sha256,
        "sha1": sha1,
        "md5": md5,
        "size_bytes": common.to_int(
            common.get_value(
                row, ["Size", "SizeBytes", "File Size"]
            )
        ),
        "verification_status": verification_status,
        "verified": verified,
        "reference_sha256": common.SYS_SHA256,
        "sha256_matches_reference": (
            sha256.casefold() == common.SYS_SHA256.casefold()
            if sha256
            else None
        ),
        "sha1_matches_reference": (
            sha1.casefold() == common.SYS_SHA1.casefold()
            if sha1
            else None
        ),
        "md5_matches_reference": (
            md5.casefold() == common.SYS_MD5.casefold()
            if md5
            else None
        ),
        "raw_record": {
            key: value
            for key, value in row.items()
            if common.clean(value) is not None
        }
    }

    return common.make_event(
        event_id=f"C2EXP-{line_number:04d}",
        analysis_id=analysis_id,
        category="integrity",
        action="sample_identity_metadata_observed",
        target=target,
        observation_type="artifact_metadata",
        source_file=source_file,
        source_locator=f"row {line_number}",
        details=details,
        timestamp_utc=None,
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

    if not fieldnames:
        return []

    filename = file_path.name.casefold()

    if looks_like_sample_identity(fieldnames, filename):
        parser = parse_sample_identity_row
    elif looks_like_download_history(fieldnames):
        parser = parse_download_row
    elif looks_like_browser_history(fieldnames):
        parser = parse_browser_row
    elif looks_like_hosts_csv(fieldnames, filename):
        parser = parse_hosts_row
    else:
        return []

    source_file = common.source_relative(case_root, file_path)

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

    fieldnames = list(first.keys())

    filename = file_path.name.casefold()

    if looks_like_sample_identity(fieldnames, filename):
        parser = parse_sample_identity_row
    elif looks_like_download_history(fieldnames):
        parser = parse_download_row
    elif looks_like_browser_history(fieldnames):
        parser = parse_browser_row
    elif looks_like_hosts_csv(fieldnames, filename):
        parser = parse_hosts_row
    else:
        return []

    source_file = common.source_relative(case_root, file_path)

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


def parse_hosts_text(
    file_path, case_root, analysis_id, tool_version
):
    source_file = common.source_relative(case_root, file_path)

    text = common.safe_read_text(file_path)

    events = []

    for line_number, line in enumerate(
        text.splitlines(), start=1
    ):
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        stripped = stripped.split("#", 1)[0].strip()

        if not stripped:
            continue

        parts = stripped.split()

        if len(parts) < 2:
            continue

        ip = parts[0]
        hostnames = parts[1:]

        details = {
            "tool": TOOL,
            "tool_version": tool_version,
            "export_type": "hosts_file",
            "hosts_path": source_file,
            "ip": ip,
            "hostnames": hostnames,
            "raw_line": stripped
        }

        events.append(common.make_event(
            event_id=f"C2EXP-{line_number:04d}",
            analysis_id=analysis_id,
            category="network",
            action="hosts_file_entry_observed",
            target=stripped,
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
        ))

    if events:
        return events

    details = {
        "tool": TOOL,
        "tool_version": tool_version,
        "export_type": "hosts_file",
        "hosts_path": source_file,
        "entry_count": 0,
        "content": text
    }

    return [common.make_event(
        event_id="C2EXP-0001",
        analysis_id=analysis_id,
        category="network",
        action="hosts_file_recovered",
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
        feature_ids=[]
    )]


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

    if is_hosts_text(header=None, file_path=file_path):
        return parse_hosts_text(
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
                patterns=(
                    "*.csv", "*.json", "*.jsonl",
                    "hosts", "hosts.txt", "*hosts*.txt"
                )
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

    return common.assign_event_ids(events, "C2EXP-")


def main():
    case_root = common.CASES_ROOT / "sysinternals"

    events = parse_all(case_root)

    common.write_intermediate(
        "case2_exports_events.json", events
    )

    print("=" * 65)
    print("ForensicGap - Case 2 Exports Parser")
    print("=" * 65)
    print(f"Extracted records: {len(events)}")


if __name__ == "__main__":
    main()
