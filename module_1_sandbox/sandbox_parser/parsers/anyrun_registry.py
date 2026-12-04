
from pathlib import Path
from collections import Counter
import re

from sandbox_parser.utils.evidence_utils import (
    read_text,
    write_json
)

BASE = (
    Path(__file__).resolve().parents[2]
    / "sandbox_reports"
    / "custom_executable"
)

OUTPUT = (
    Path(__file__).resolve().parents[1]
    / "output"
)

SOURCE_FILE = (
    "anyrun_windows10/logs/"
    "ANYRUN_Registry_Events.txt"
)

ANALYSIS_ID = "ANYRUN_WIN10_001"


def parse_registry(file_path):

    text = read_text(file_path).replace("**", "")

    pattern = re.compile(
        r"(?m)^[ \t]*\+?([\d,]+)[ \t]*ms[ \t]*$"
    )

    matches = list(pattern.finditer(text))

    if not matches:
        raise ValueError("No registry records found")

    events = []

    for index, match in enumerate(matches):

        end = (
            matches[index + 1].start()
            if index + 1 < len(matches)
            else len(text)
        )

        lines = [
            line.strip()
            for line in text[match.end():end].splitlines()
            if line.strip()
        ]

        if len(lines) < 4:
            raise ValueError(
                f"Incomplete registry record {index + 1}"
            )

        operation = lines[0].lower().replace(" ", "_")

        value_name = lines[1]
        registry_key = lines[2]
        registry_data = "\n".join(lines[3:])

        if not registry_key.upper().startswith(
            ("HKEY_", "HKCU\\", "HKLM\\",
             "HKCR\\", "HKU\\", "HKCC\\")
        ):
            raise ValueError(
                f"Invalid registry path in record {index + 1}"
            )

        related = (
            "\\forensicgap\\bluetrace\\"
            in registry_key.lower()
        )

        features = []

        if related:

            if operation == "create_key":
                features = ["F10"]

            elif operation == "write":

                if value_name.lower() == "experimentstatus":
                    features = ["F10", "F11"]

                elif value_name.lower() == "temporarymarker":
                    features = ["F10", "F12"]

            elif operation == "delete_value":

                if value_name.lower() == "temporarymarker":
                    features = ["F12"]

        run_match = re.search(
            r"FG_Run_\d+_\d+",
            registry_key
        )

        event = {
            "event_id": f"AR-REG-{index + 1:03d}",

            "analysis_id": ANALYSIS_ID,

            "evidence_source": "anyrun",

            "category": "registry",

            "action": operation,

            "timestamp_utc": None,

            "relative_time_ms": int(
                match.group(1).replace(",", "")
            ),

            "process_name": "ForensicGap_Test.exe",

            "process_id": 2932,

            "parent_process_id": None,

            "target": registry_key + "\\" + value_name,

            "observation_type": "direct_event",

            "source_file": SOURCE_FILE,

            "source_locator": (
                f"Registry record {index + 1}"
            ),

            "details": {
                "registry_key": registry_key,

                "value_name": value_name,

                "registry_data": registry_data,

                "activity_scope": (
                    "experiment_related"
                    if related
                    else "other_runtime_activity"
                ),

                "run_id": (
                    run_match.group(0)
                    if run_match else None
                )
            },

            "feature_ids": features
        }

        events.append(event)

    return events


def main():

    events = parse_registry(BASE / SOURCE_FILE)

    output_file = (
        OUTPUT / "anyrun_registry_events.json"
    )

    write_json(output_file, events)

    counts = Counter(
        event["action"]
        for event in events
    )

    related = [
        event for event in events
        if event["details"]["activity_scope"]
        == "experiment_related"
    ]

    print("=" * 65)
    print("ForensicGap - ANY.RUN Registry Parser")
    print("=" * 65)

    print("\nExperiment-related registry events:")

    for event in related:

        details = event["details"]

        print(
            f"[{event['event_id']}] "
            f"{event['action']} | "
            f"{details['value_name']} | "
            f"{details['registry_data']}"
        )

    print("\nOperation summary:")

    for operation, count in counts.items():
        print(f"{operation}: {count}")

    print("\nTotal extracted records:", len(events))

    print("Experiment-related records:", len(related))

    print(
        "Other runtime records:",
        len(events) - len(related)
    )

    print("\nOutput:", output_file)

    print("=" * 65)


if __name__ == "__main__":
    main()
