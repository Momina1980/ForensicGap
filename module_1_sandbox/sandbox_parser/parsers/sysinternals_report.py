from pathlib import Path
from collections import Counter

from bs4 import BeautifulSoup

from sandbox_parser.utils.evidence_utils import write_json

from sandbox_parser.parsers.anyrun_report import (
    parse_general_information,
    parse_processes,
    parse_dropped_files,
    parse_behavior,
    get_label_value,
    get_section
)


BASE = (
    Path(__file__).resolve().parents[2]
    / "sandbox_reports"
    / "sysinternals"
)

OUTPUT = (
    Path(__file__).resolve().parents[1]
    / "output"
)

ANALYSIS_ID = "SYS_ANYRUN_001"

EXPECTED_SHA256 = (
    "72e6d1728a546c2f3ee32c063ed09fa6"
    "ba8c46ac33b0dd2e354087c1ad26ef48"
)


def adapt_events(events, prefix):

    for index, event in enumerate(events, 1):

        event["event_id"] = (
            f"SYS_HTML_{prefix}_{index:03d}"
        )

        event["analysis_id"] = ANALYSIS_ID

        # Remove Case 1 feature associations.
        event["feature_ids"] = []

        name = event.get("process_name")
        pid = event.get("process_id")

        if name is None or pid is None:
            attribution = "unknown"

        elif (
            name.casefold() == "sysinternals[1].exe"
            and pid == 320
        ):
            attribution = "sample_process"

        else:
            attribution = "other_process"

        event["details"][
            "process_attribution"
        ] = attribution

    return events


def main():

    reports = list(
        (BASE / "anyrun" / "reports")
        .glob("*.report.html")
    )

    if len(reports) != 1:
        raise ValueError(
            f"Expected one HTML report, found {len(reports)}"
        )

    report = reports[0]

    source_file = (
        "anyrun/reports/" + report.name
    )

    soup = BeautifulSoup(
        report.read_bytes(),
        "html.parser"
    )

    information = parse_general_information(soup)

    actual_sha256 = information["SHA256"].lower()

    if actual_sha256 != EXPECTED_SHA256:
        raise ValueError("Sample SHA-256 mismatch")

    process_events = adapt_events(
        parse_processes(soup, source_file),
        "PROC"
    )

    dropped_events = adapt_events(
        parse_dropped_files(soup, source_file),
        "DROP"
    )

    for tag in soup(["script", "style", "svg"]):
        tag.decompose()

    text = soup.get_text("\n", strip=True)

    behavior_events = adapt_events(
        parse_behavior(text, source_file),
        "BEH"
    )

    network = get_label_value(
        text, "Network:"
    )

    network_configuration = {
        "off": "disabled",
        "on": "enabled"
    }.get(
        str(network).lower(), "unknown"
    )

    metadata = {
        "sample": {
            "name": information["File name"],
            "sha256": actual_sha256,
            "sample_type": "malware",
            "size_bytes": None
        },

        "analysis": {
            "analysis_id": ANALYSIS_ID,
            "platform": "anyrun",
            "operating_system": information.get(
                "OS", "Unknown"
            ),
            "run_id": None,
            "report_url": (
                "https://app.any.run/tasks/"
                "8e1a02c1-e5e0-453d-9a1c-2d372662a1e3"
            ),
            "network_configuration":
                network_configuration,

            "verdict": information.get("Verdict"),
            "threat_score": None,
            "source_files": [source_file],

            "limitations": [
                "Existing historical sandbox report",
                "Some observations lack process attribution",
                "Absolute event timestamps unavailable",
                "Sandbox activity may include background processes",
                "Endpoint sample identity verification pending",
                "No controlled malware ground truth available"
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

    events = (
        process_events
        + behavior_events
        + dropped_events
    )

    OUTPUT.mkdir(
        parents=True,
        exist_ok=True
    )

    write_json(
        OUTPUT / "sysinternals_report_metadata.json",
        metadata
    )

    write_json(
        OUTPUT / "sysinternals_report_events.json",
        events
    )

    print("=" * 65)
    print("ForensicGap - SysInternals HTML Parser")
    print("=" * 65)

    print("Sample:", information["File name"])
    print("SHA-256:", actual_sha256)
    print("Sample identity verification: PASSED")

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

    print("Process records:", len(process_events))

    print(
        "Behavioral observations:",
        len(behavior_events)
    )

    print(
        "Dropped file records:",
        len(dropped_events)
    )

    print("\nProcess attribution:")

    for name, count in Counter(
        event["details"]["process_attribution"]
        for event in events
    ).items():

        print(f"{name}: {count}")

    print("\nTotal extracted records:", len(events))

    print("\nGenerated output:")
    print("sysinternals_report_metadata.json")
    print("sysinternals_report_events.json")

    print("=" * 65)


if __name__ == "__main__":
    main()