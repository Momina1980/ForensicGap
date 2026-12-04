
from pathlib import Path, PureWindowsPath
from collections import Counter
from urllib.parse import urlsplit
import re

from pypdf import PdfReader

from sandbox_parser.utils.evidence_utils import (
    read_text,
    read_json,
    write_json
)

from sandbox_parser.parsers.anyrun_filesystem import (
    FEATURE_MAPPING
)


BASE = (
    Path(__file__).resolve().parents[2]
    / "sandbox_reports"
    / "custom_executable"
    / "triage_windows10"
)

OUTPUT = (
    Path(__file__).resolve().parents[1]
    / "output"
)

ANALYSIS_ID = "TRIAGE_WIN10_001"

EXPECTED_SHA256 = (
    "D7B75E23EAE7A78C0141AD179B79FF2"
    "ECA28B0CA750F1ABF5CB1ED06314D7F8A"
)


def make_event(
    category,
    action,
    target,
    source_file,
    source_locator,
    details,
    observation_type="artifact_metadata",
    process_name=None,
    process_id=None,
    feature_ids=None
):

    return {
        "event_id": "",
        "analysis_id": ANALYSIS_ID,
        "evidence_source": "triage",
        "category": category,
        "action": action,
        "target": target,
        "timestamp_utc": None,
        "relative_time_ms": None,
        "process_name": process_name,
        "process_id": process_id,
        "parent_process_id": None,
        "observation_type": observation_type,
        "source_file": source_file,
        "source_locator": source_locator,
        "details": details,
        "feature_ids": feature_ids or []
    }


def get_section(text, start, end=None):

    start_index = text.find(start)

    if start_index == -1:
        raise ValueError(
            f"Section not found: {start}"
        )

    start_index += len(start)

    end_index = (
        text.find(end, start_index)
        if end else len(text)
    )

    if end_index == -1:
        end_index = len(text)

    return text[start_index:end_index].strip()


def get_value(text, label):

    match = re.search(
        rf"(?m)^{re.escape(label)}\s*\n([^\n]+)",
        text
    )

    return (
        match.group(1).strip()
        if match else None
    )


def load_hash_reference():

    reference = {}

    source = OUTPUT / "anyrun_filesystem_events.json"

    if not source.exists():
        return reference

    for event in read_json(source):

        details = event["details"]

        file_hash = details.get("hash")

        file_name = details.get("file_name")

        if file_hash and file_name:

            reference.setdefault(
                file_hash.lower(), set()
            ).add(file_name)

    return reference


def parse_pdf_processes(section, source):

    events = []

    lines = section.splitlines()

    for index, line in enumerate(lines):

        path = line.strip()

        if not re.fullmatch(
            r"[A-Za-z]:\\.+\.exe",
            path,
            re.IGNORECASE
        ):
            continue

        name = PureWindowsPath(path).name

        command_line = (
            lines[index + 1].strip()
            if index + 1 < len(lines)
            else None
        )

        features = (
            ["F01"]
            if name.lower() == "forensicgap_test.exe"
            else []
        )

        events.append(
            make_event(
                category="process",
                action="process_observed",
                target=path,
                source_file=source,
                source_locator=(
                    "Part 4.4 Processes, "
                    f"line {index + 1}"
                ),
                process_name=name,
                details={
                    "command_line": command_line,
                    "parent_relationship": None
                },
                feature_ids=features
            )
        )

    return events


def parse_signatures(section, source):

    events = []

    lines = section.splitlines()

    for index, line in enumerate(lines):

        title = line.strip()

        if not (
            title.startswith("Suspicious use of")
            or title == "Modifies registry class"
        ):
            continue

        description = []

        for following in lines[index + 1:]:

            following = following.strip()

            if (
                following.startswith("Suspicious use of")
                or following == "Modifies registry class"
            ):
                break

            if following:
                description.append(following)

        events.append(
            make_event(
                category="behavioral_indicator",
                action="indicator_reported",
                target=title,
                source_file=source,
                source_locator="Part 4.3 Signatures",
                observation_type="behavioral_indicator",
                details={
                    "reported_description": (
                        " ".join(description)
                    ),
                    "independently_verified": False
                }
            )
        )

    return events


def parse_network(section, source):

    events = []

    pattern = re.compile(
        r"(?m)^([A-Z]{2})\s+"
        r"(\S+)\s+(\S+)\s+(tcp|udp)\s*$",
        re.IGNORECASE
    )

    for match in pattern.finditer(section):

        country, destination, domain, protocol = (
            match.groups()
        )

        events.append(
            make_event(
                category="network",
                action="network_destination_observed",
                target=domain,
                source_file=source,
                source_locator="Part 4.5 Network",
                details={
                    "country": country,
                    "destination": destination,
                    "protocol": protocol,
                    "process_attribution": "unknown",
                    "experiment_related": None
                }
            )
        )

    return events


def parse_files(section, source):

    events = []

    references = load_hash_reference()

    pattern = re.compile(
        r"(?m)^([A-Za-z]:\\[^\n]+)\s*\n"
        r"MD5\s+([a-fA-F0-9]{32})\s*\n"
        r"SHA1\s+([a-fA-F0-9]{40})\s*\n"
        r"SHA256\s+([a-fA-F0-9]{64})"
    )

    for index, match in enumerate(
        pattern.finditer(section), start=1
    ):

        original_path, md5, sha1, sha256 = (
            match.groups()
        )

        original_path = original_path.strip()

        original_name = PureWindowsPath(
            original_path
        ).name

        candidates = references.get(
            md5.lower(), set()
        )

        file_name = original_name
        resolution = "reported_filename"

        if original_name not in FEATURE_MAPPING:

            if len(candidates) == 1:

                file_name = next(iter(candidates))

                resolution = (
                    "cross_report_md5_match"
                )

            else:

                resolution = (
                    "unresolved_or_truncated"
                )

        run_match = re.search(
            r"FG_Run_\d+_\d+",
            original_path
        )

        events.append(
            make_event(
                category="filesystem",
                action="dropped_file_observed",
                target=original_path,
                source_file=source,
                source_locator=(
                    f"Part 4.6 Files, record {index}"
                ),
                details={
                    "reported_path": original_path,
                    "reported_file_name": original_name,
                    "file_name": file_name,
                    "filename_resolution": resolution,
                    "md5": md5.lower(),
                    "sha1": sha1.lower(),
                    "sha256": sha256.lower(),
                    "run_id": (
                        run_match.group(0)
                        if run_match else None
                    )
                },
                feature_ids=FEATURE_MAPPING.get(
                    file_name, []
                )
            )
        )

    return events


def parse_activity_log(file_path):

    source = (
        "triage_windows10/logs/"
        + file_path.name
    )

    text = read_text(file_path)

    headings = list(
        re.finditer(
            r"(?m)^(Process Create|"
            r"Registry Read|HTTP Request)\s*$",
            text
        )
    )

    events = []

    for index, heading in enumerate(headings):

        end = (
            headings[index + 1].start()
            if index + 1 < len(headings)
            else len(text)
        )

        block = text[heading.end():end]

        lines = [
            line.strip()
            for line in block.splitlines()
            if line.strip()
        ]

        if len(lines) % 2 != 0:

            raise ValueError(
                f"Incomplete activity log record "
                f"{index + 1}"
            )

        record = dict(
            zip(lines[::2], lines[1::2])
        )

        event_type = heading.group(1)

        record["original_event_type"] = event_type

        locator = (
            f"Activity log record {index + 1}"
        )

        if event_type == "Process Create":

            image = record.get("image", "")

            name = PureWindowsPath(image).name

            pid = record.get("pid", "")

            action = (
                "existing_process_observed"
                if record.get("kind") == "Existing"
                else "process_creation_reported"
            )

            event = make_event(
                category="process",
                action=action,
                target=image,
                source_file=source,
                source_locator=locator,
                observation_type="direct_event",
                process_name=name,
                process_id=(
                    int(pid) if pid.isdigit()
                    else None
                ),
                details=record
            )

        elif event_type == "Registry Read":

            event = make_event(
                category="registry",
                action="read_reported",
                target=record.get("path", ""),
                source_file=source,
                source_locator=locator,
                observation_type="direct_event",
                details=record
            )

        else:

            url = record.get("url", "")

            record["domain"] = urlsplit(
                url
            ).hostname

            record["process_attribution"] = "unknown"

            event = make_event(
                category="network",
                action="http_request_reported",
                target=url,
                source_file=source,
                source_locator=locator,
                observation_type="direct_event",
                details=record
            )

        events.append(event)

    return events


def main():

    reports = list(
        (BASE / "reports").glob("*.pdf")
    )

    if len(reports) != 1:
        raise ValueError(
            "Expected exactly one Triage PDF"
        )

    report = reports[0]

    source = (
        "triage_windows10/reports/" + report.name
    )

    reader = PdfReader(report)

    text = "\n".join(
        page.extract_text() or ""
        for page in reader.pages
    )

    # Exclude Windows 11 and the table of contents.
    start = re.search(
        r"Part 4\. Analysis: behavioral1\s*"
        r"\n4\.\s*1\. Detonation Overview\s*"
        r"\nTarget",
        text
    )

    if not start:
        raise ValueError(
            "Windows 10 behavioral section not found"
        )

    text = text[start.start():]

    text = text.split(
        "Part 5. Analysis: behavioral2",
        1
    )[0]

    sha256 = get_value(text, "SHA256")

    if (
        not sha256
        or sha256.upper() != EXPECTED_SHA256
    ):
        raise ValueError(
            "Sample SHA-256 verification failed"
        )

    signature_section = get_section(
        text,
        "4. 3. Signatures",
        "4. 4. Processes"
    )

    process_section = get_section(
        text,
        "4. 4. Processes",
        "4. 5. Network"
    )

    network_section = get_section(
        text,
        "4. 5. Network",
        "4. 6. Files"
    )

    file_section = get_section(
        text,
        "4. 6. Files"
    )

    pdf_processes = parse_pdf_processes(
        process_section, source
    )

    signatures = parse_signatures(
        signature_section, source
    )

    network = parse_network(
        network_section, source
    )

    files = parse_files(
        file_section, source
    )

    log_file = (
        BASE / "logs"
        / "Triage_Windows10_Process_Events.txt"
    )

    log_events = parse_activity_log(log_file)

    events = (
        pdf_processes
        + signatures
        + network
        + files
        + log_events
    )

    for index, event in enumerate(
        events, start=1
    ):

        event["event_id"] = (
            f"TR-W10-{index:03d}"
        )

    run_ids = sorted({
        event["details"]["run_id"]
        for event in files
        if event["details"].get("run_id")
    })

    metadata = {
        "sample": {
            "name": get_value(text, "Target"),
            "sha256": sha256.upper(),
            "sample_type": "benign_emulator",
            "size_bytes": None
        },
        "analysis": {
            "analysis_id": ANALYSIS_ID,
            "platform": "triage",
            "operating_system": "Windows 10",
            "run_id": (
                run_ids[0]
                if len(run_ids) == 1
                else None
            ),
            "report_url": (
                "https://tria.ge/"
                "261203-vyn4kagy4v/behavioral1"
            ),
            "network_configuration": "unknown",
            "verdict": None,
            "threat_score": None,
            "source_files": [
                source,
                (
                    "triage_windows10/logs/"
                    + log_file.name
                )
            ],
            "limitations": [
                "Structured API access unavailable",
                "Activity logs are partial excerpts",
                "Some PDF file paths are truncated",
                "Network process attribution unavailable",
                "Dedicated registry changes not recovered",
                "PCAPNG unavailable",
                "Windows 11 excluded from scope",
                "Raw log timestamp units unverified"
            ]
        },
        "platform_reported": get_value(
            text, "Platform"
        ),
        "submitted_reported": get_value(
            text, "Submitted"
        ),
        "kernel_duration_reported": get_value(
            text, "Max time kernel"
        ),
        "network_duration_reported": get_value(
            text, "Max time network"
        ),
        "memory_dump_files": sorted(
            path.name
            for path in (BASE / "memory").glob("*.dmp")
        )
    }

    write_json(
        OUTPUT / "triage_report_metadata.json",
        metadata
    )

    write_json(
        OUTPUT / "triage_report_events.json",
        events
    )

    print("=" * 65)
    print("ForensicGap - Triage Windows 10 Parser")
    print("=" * 65)

    print("Sample:", metadata["sample"]["name"])
    print("SHA-256 verification: PASSED")
    print("Windows 11 excluded: YES")

    print("\nExtracted PDF observations:")
    print("Processes:", len(pdf_processes))
    print("Signatures:", len(signatures))
    print("Network destinations:", len(network))
    print("File artifacts:", len(files))

    print("\nRecovered artifact names:")

    for event in files:

        details = event["details"]

        print(
            details["file_name"],
            "|",
            details["filename_resolution"]
        )

    print("\nDetailed activity log records:")
    print("Records:", len(log_events))

    print("\nCombined evidence summary:")

    for category, count in Counter(
        e["category"] for e in events
    ).items():

        print(f"{category}: {count}")

    print("\nTotal observations:", len(events))

    print(
        "Memory dumps available:",
        len(metadata["memory_dump_files"])
    )

    print("\nGenerated files:")
    print("triage_report_metadata.json")
    print("triage_report_events.json")

    print("=" * 65)


if __name__ == "__main__":
    main()
