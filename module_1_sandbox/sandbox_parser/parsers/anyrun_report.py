
from pathlib import Path, PureWindowsPath
import re
from collections import Counter

from bs4 import BeautifulSoup

from sandbox_parser.utils.evidence_utils import (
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
    / "anyrun_windows10"
)

OUTPUT = (
    Path(__file__).resolve().parents[1]
    / "output"
)

ANALYSIS_ID = "ANYRUN_WIN10_001"

EXPECTED_SHA256 = (
    "D7B75E23EAE7A78C0141AD179B79FF2"
    "ECA28B0CA750F1ABF5CB1ED06314D7F8A"
)


def clean(text):
    return " ".join(text.split())


def table_rows(table):

    return [
        row for row in table.find_all("tr")
        if row.find_parent("table") is table
    ]


def row_cells(row):

    return [
        cell.get_text(" ", strip=True)
        for cell in row.find_all(
            ["td", "th"], recursive=False
        )
    ]


def find_table(soup, required_headers):

    for table in soup.find_all("table"):

        rows = table_rows(table)

        if not rows:
            continue

        headers = row_cells(rows[0])

        if all(h in headers for h in required_headers):
            return table

    raise ValueError(
        f"Required table not found: {required_headers}"
    )


def get_label_value(text, label):

    lines = text.splitlines()

    for index, line in enumerate(lines):

        if line.strip() == label:

            if index + 1 < len(lines):
                return lines[index + 1].strip()

    return None


def get_section(text, start, end):

    lines = text.splitlines()

    for index, line in enumerate(lines):

        if line.strip() != start:
            continue

        for stop in range(index + 1, len(lines)):

            if lines[stop].strip() == end:

                return "\n".join(
                    lines[index + 1:stop]
                )

    return None


def make_event(
    event_id,
    category,
    action,
    target,
    observation_type,
    source_file,
    source_locator,
    details,
    process_name=None,
    process_id=None,
    parent_process_id=None,
    feature_ids=None
):

    return {
        "event_id": event_id,
        "analysis_id": ANALYSIS_ID,
        "evidence_source": "anyrun",
        "category": category,
        "action": action,
        "timestamp_utc": None,
        "relative_time_ms": None,
        "process_name": process_name,
        "process_id": process_id,
        "parent_process_id": parent_process_id,
        "target": target,
        "observation_type": observation_type,
        "source_file": source_file,
        "source_locator": source_locator,
        "details": details,
        "feature_ids": feature_ids or []
    }


def parse_general_information(soup):

    for table in soup.find_all("table"):

        data = {}

        for row in table_rows(table):

            cells = row_cells(row)

            if len(cells) == 2:

                key = cells[0].rstrip(":")
                data[key] = cells[1]

        if "File name" in data and "SHA256" in data:

            return data

    raise ValueError(
        "General information table not found"
    )


def parse_processes(soup, source_file):

    table = find_table(
        soup,
        ["PID", "CMD", "Path", "Parent process"]
    )

    processes = []

    for index, row in enumerate(
        table_rows(table), start=1
    ):

        cells = row_cells(row)

        if len(cells) < 5:
            continue

        if not cells[0].isdigit():
            continue

        pid = int(cells[0])

        command_line = cells[1]
        image_path = cells[2]
        indicators = cells[3]
        parent_name = cells[4]

        process_name = PureWindowsPath(
            image_path
        ).name

        processes.append({
            "pid": pid,
            "process_name": process_name,
            "path": image_path,
            "command_line": command_line,
            "indicators": indicators,
            "parent_name": parent_name,
            "row": index
        })

    events = []

    for process in processes:

        name = process["process_name"]

        features = []

        if name.lower() == "forensicgap_test.exe":
            features = ["F01"]

        elif (
            name.lower() == "calc.exe"
            and process["parent_name"].lower()
            == "forensicgap_test.exe"
        ):
            features = ["F02"]

        events.append(
            make_event(
                event_id=f"AR-PROC-{process['pid']}",
                category="process",
                action="process_observed",
                target=process["path"],
                observation_type="direct_event",
                source_file=source_file,
                source_locator=(
                    "Process information row "
                    f"{process['row']}"
                ),
                process_name=name,
                process_id=process["pid"],
                details={
                    "command_line":
                        process["command_line"],
                    "parent_process_name":
                        process["parent_name"],
                    "reported_indicators":
                        process["indicators"]
                },
                feature_ids=features
            )
        )

    return events


def parse_behavior(text, source_file):

    section = get_section(
        text,
        "Behavior activities",
        "Malware configuration"
    )

    if section is None:
        raise ValueError(
            "Behavior activities section not found"
        )

    events = []

    severity = None
    description = None

    for line in section.splitlines():

        line = line.strip()

        if line in [
            "MALICIOUS",
            "SUSPICIOUS",
            "INFO"
        ]:

            severity = line.lower()
            description = None
            continue

        if line.startswith("No "):
            description = None
            continue

        if line == "Add for printing":
            continue

        match = re.fullmatch(
            r"(.+?)\s*\(PID:\s*(\d+)\)",
            line
        )

        if match and description:

            name = match.group(1)
            pid = int(match.group(2))

            events.append(
                make_event(
                    event_id=(
                        f"AR-BEH-{len(events)+1:03d}"
                    ),
                    category="behavioral_indicator",
                    action="indicator_reported",
                    target=description,
                    observation_type=(
                        "behavioral_indicator"
                    ),
                    source_file=source_file,
                    source_locator=(
                        "Behavior activities: "
                        + description
                    ),
                    process_name=name,
                    process_id=pid,
                    details={
                        "severity": severity
                    }
                )
            )

        elif not match:

            description = line

    return events


def parse_dropped_files(soup, source_file):

    table = find_table(
        soup,
        ["PID", "Process", "Filename", "Type"]
    )

    rows = table_rows(table)

    events = []

    for index, row in enumerate(rows):

        cells = row_cells(row)

        if not cells or not cells[0].isdigit():
            continue

        if len(cells) < 4:
            continue

        pid = int(cells[0])
        process_name = cells[1]
        artifact_path = cells[2]
        file_type = cells[-1]

        file_name = PureWindowsPath(
            artifact_path
        ).name

        hash_text = ""

        if index + 1 < len(rows):

            following = row_cells(rows[index + 1])

            if (
                following
                and not following[0].isdigit()
            ):
                hash_text = rows[index + 1].get_text(
                    " ", strip=True
                )

        md5_match = re.search(
            r"MD5:\s*([a-fA-F0-9]{32})",
            hash_text
        )

        sha_match = re.search(
            r"SHA256:\s*([a-fA-F0-9]{64})",
            hash_text
        )

        features = []

        if process_name.lower() == "forensicgap_test.exe":

            features = FEATURE_MAPPING.get(
                file_name, []
            )

        events.append(
            make_event(
                event_id=(
                    f"AR-DROP-{len(events)+1:03d}"
                ),
                category="filesystem",
                action="dropped_file_observed",
                target=artifact_path,
                observation_type="artifact_metadata",
                source_file=source_file,
                source_locator=(
                    f"Dropped files row {index+1}"
                ),
                process_name=process_name,
                process_id=pid,
                details={
                    "file_name": file_name,
                    "file_type": file_type,
                    "md5": (
                        md5_match.group(1).lower()
                        if md5_match else None
                    ),
                    "sha256": (
                        sha_match.group(1).lower()
                        if sha_match else None
                    )
                },
                feature_ids=features
            )
        )

    return events


def main():

    reports = list(
        (BASE / "reports").glob("*.report.html")
    )

    if len(reports) != 1:

        raise ValueError(
            f"Expected one HTML report, found {len(reports)}"
        )

    report = reports[0]

    source_file = (
        "anyrun_windows10/reports/" + report.name
    )

    soup = BeautifulSoup(
        report.read_bytes(),
        "html.parser"
    )

    information = parse_general_information(soup)

    actual_sha256 = information["SHA256"].upper()

    if actual_sha256 != EXPECTED_SHA256:

        raise ValueError(
            "Unexpected executable SHA-256"
        )

    process_events = parse_processes(
        soup, source_file
    )

    dropped_events = parse_dropped_files(
        soup, source_file
    )

    for tag in soup(["script", "style", "svg"]):
        tag.decompose()

    text = soup.get_text("\n", strip=True)

    behavior_events = parse_behavior(
        text, source_file
    )

    network = get_label_value(
        text, "Network:"
    )

    network_configuration = {
        "off": "disabled",
        "on": "enabled"
    }.get(network, "unknown")

    metadata = {
        "sample": {
            "name": information["File name"],
            "sha256": actual_sha256,
            "sample_type": "benign_emulator",
            "size_bytes": None
        },
        "analysis": {
            "analysis_id": ANALYSIS_ID,
            "platform": "anyrun",
            "operating_system": information.get(
                "OS", "Unknown"
            ),
            "run_id": None,
            "report_url": information.get(
                "Full analysis"
            ),
            "network_configuration":
                network_configuration,
            "verdict": information.get("Verdict"),
            "threat_score": None,
            "source_files": [source_file],
            "limitations": [
                "Structured sandbox export unavailable",
                "Text report omits some detailed events",
                "External networking disabled",
                "Absolute event timestamps unavailable"
            ]
        },
        "original_report_information": information,
        "task_duration_reported": get_label_value(
            text, "Task duration:"
        ),
        "additional_time_reported": get_label_value(
            text, "Additional time used:"
        ),
        "activity_sections": {
            "registry": get_section(
                text,
                "Registry activity",
                "Files activity"
            ),
            "network": get_section(
                text,
                "Network activity",
                "Debug output strings"
            )
        }
    }

    ioc_file = BASE / "reports" / "iocs.json"

    if ioc_file.is_file():

        metadata["reported_iocs"] = read_json(
            ioc_file
        )

        metadata["analysis"]["source_files"].append(
            "anyrun_windows10/reports/iocs.json"
        )

    events = (
        process_events
        + behavior_events
        + dropped_events
    )

    write_json(
        OUTPUT / "anyrun_report_metadata.json",
        metadata
    )

    write_json(
        OUTPUT / "anyrun_report_events.json",
        events
    )

    print("=" * 65)
    print("ForensicGap - ANY.RUN Report Parser")
    print("=" * 65)

    print(
        "Sample:",
        information["File name"]
    )

    print("SHA-256:", actual_sha256)
    print("SHA-256 verification: PASSED")

    print(
        "OS:",
        metadata["analysis"]["operating_system"]
    )

    print(
        "Verdict:",
        metadata["analysis"]["verdict"]
    )

    print("Network:", network_configuration)

    print("\nExtracted evidence:")

    print(
        "Process records:",
        len(process_events)
    )

    print(
        "Behavioral observations:",
        len(behavior_events)
    )

    print(
        "Dropped file records:",
        len(dropped_events)
    )

    print(
        "IOC JSON loaded:",
        "reported_iocs" in metadata
    )

    print("\nEvent category summary:")

    for category, count in Counter(
        e["category"] for e in events
    ).items():

        print(f"{category}: {count}")

    print("\nTotal extracted records:", len(events))

    print("\nGenerated output:")

    print("anyrun_report_metadata.json")
    print("anyrun_report_events.json")

    print("=" * 65)


if __name__ == "__main__":
    main()
