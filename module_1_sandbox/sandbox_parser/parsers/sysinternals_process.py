import re
from pathlib import Path

from sandbox_parser.utils.evidence_utils import (
    read_text,
    write_json
)

ANALYSIS_ID = "SYS_ANYRUN_001"

SOURCE_FILE = (
    "anyrun/logs/ANYRUN_Process_Information.txt"
)


def parse_process(file_path):

    raw_text = read_text(file_path)

    lines = [
        (i, line.strip())
        for i, line in enumerate(
            raw_text.splitlines(), 1
        )
        if line.strip()
    ]

    def get_value(label):
        for index, (_, line) in enumerate(lines):
            if line.lower() == label.lower():
                return lines[index + 1][1]

        raise ValueError(f"Missing field: {label}")

    process_name = lines[0][1]
    version = lines[1][1]
    description = lines[2][1]

    username = get_value("Username:")
    start_time = get_value("Start:")
    score = int(get_value("Indicators:"))
    command_line = get_value("Command line")

    relative_time = int(
        re.search(r"\d+", start_time).group()
    )

    events = [{
        "event_id": "SYS_PROC_001",
        "analysis_id": ANALYSIS_ID,
        "evidence_source": "anyrun",
        "category": "process",
        "action": "process_execution_reported",
        "target": process_name,
        "timestamp_utc": None,
        "relative_time_ms": relative_time,
        "process_name": process_name,
        "process_id": None,
        "parent_process_id": None,
        "observation_type": "artifact_metadata",
        "source_file": SOURCE_FILE,
        "source_locator": "Process information header",
        "details": {
            "version": version,
            "description": description,
            "username": username,
            "command_line": command_line,
            "reported_threat_score": score,
            "pid_available_in_source": False
        },
        "feature_ids": []
    }]

    behaviors = {}

    severity = None
    current_technique = None
    behavior_section = False
    remaining_mapped = 0

    severity_mapping = {
        "danger": "malicious",
        "warning": "suspicious",
        "other": "informational"
    }

    for line_number, line in lines:

        if line in severity_mapping:

            behavior_section = True
            severity = severity_mapping[line]
            current_technique = None
            remaining_mapped = 0
            continue

        if not behavior_section:
            continue

        if line.isdigit():
            continue

        technique_match = re.fullmatch(
            r"(T\d{4}(?:\.\d{3})?)\s+"
            r"(.+?)\s+\((\d+)\)",
            line
        )

        if technique_match:

            current_technique = {
                "technique_id": technique_match.group(1),
                "technique_name": technique_match.group(2)
            }

            remaining_mapped = int(
                technique_match.group(3)
            )

            continue

        key = line.casefold()

        if key not in behaviors:

            behaviors[key] = {
                "description": line,
                "severities": [],
                "mitre_techniques": [],
                "source_lines": []
            }

        behavior = behaviors[key]

        if severity not in behavior["severities"]:
            behavior["severities"].append(severity)

        behavior["source_lines"].append(line_number)

        if current_technique and remaining_mapped > 0:

            if current_technique not in behavior[
                "mitre_techniques"
            ]:

                behavior["mitre_techniques"].append(
                    current_technique.copy()
                )

            remaining_mapped -= 1

            if remaining_mapped == 0:
                current_technique = None

    for index, behavior in enumerate(
        behaviors.values(), 1
    ):

        events.append({
            "event_id": f"SYS_BEH_{index:03d}",
            "analysis_id": ANALYSIS_ID,
            "evidence_source": "anyrun",
            "category": "behavioral_indicator",
            "action": "sandbox_behavior_reported",
            "target": behavior["description"],
            "timestamp_utc": None,
            "relative_time_ms": None,
            "process_name": process_name,
            "process_id": None,
            "parent_process_id": None,
            "observation_type": "behavioral_indicator",
            "source_file": SOURCE_FILE,
            "source_locator": "Lines " + ", ".join(
                map(str, behavior["source_lines"])
            ),
            "details": {
                "reported_severities": behavior[
                    "severities"
                ],
                "mitre_techniques": behavior[
                    "mitre_techniques"
                ],
                "report_occurrences": len(
                    behavior["source_lines"]
                ),
                "mapping_source": "ANY.RUN"
            },
            "feature_ids": []
        })

    return events


def main():

    base = (
        Path(__file__).resolve().parents[2]
        / "sandbox_reports"
        / "sysinternals"
    )

    events = parse_process(base / SOURCE_FILE)

    output = (
        Path(__file__).resolve().parents[1]
        / "output"
        / "sysinternals_process_events.json"
    )

    write_json(output, events)

    behaviors = [
        event for event in events
        if event["category"] == "behavioral_indicator"
    ]

    techniques = {
        technique["technique_id"]
        for event in behaviors
        for technique in event["details"][
            "mitre_techniques"
        ]
    }

    print("ForensicGap - Process and Behavior Parser")
    print("-" * 60)

    for event in behaviors:

        mappings = [
            item["technique_id"]
            for item in event["details"][
                "mitre_techniques"
            ]
        ]

        print(
            f"{event['event_id']} | "
            f"{event['target']} | "
            f"{', '.join(mappings) or 'Unmapped'}"
        )

    print("-" * 60)
    print("Process records: 1")
    print(f"Unique behaviors: {len(behaviors)}")
    print(f"Unique MITRE techniques: {len(techniques)}")
    print(f"Total extracted records: {len(events)}")
    print(f"Output: {output}")


if __name__ == "__main__":
    main()