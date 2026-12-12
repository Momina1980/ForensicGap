import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from load_evidence import ROOT, load_evidence


FOLDER = Path(__file__).resolve().parent
SANDBOX_DIR = ROOT / "module_1_sandbox/sandbox_parser/output"
ENDPOINT_DIR = ROOT / "module_2_endpoint/output"


def timeline_entry(event):
    details = event.get("details") or {}
    return {
        "event_id": event["event_id"],
        "category": event.get("category"),
        "action": event.get("action"),
        "target": event.get("target"),
        "timestamp_utc": event.get("timestamp_utc"),
        "relative_time_ms": event.get("relative_time_ms"),
        "relative_time_basis": details.get("relative_time_basis"),
        "registry_key_last_write_utc": details.get("key_last_write_utc"),
        "source_file": event.get("source_file"),
        "source_locator": event.get("source_locator"),
    }


def build_analysis_timeline(analysis, events):
    absolute = []
    relative = defaultdict(list)
    undated = []

    for event in events:
        entry = timeline_entry(event)
        if entry["timestamp_utc"]:
            absolute.append(entry)
        elif entry["relative_time_ms"] is not None:
            basis = entry["relative_time_basis"] or "unspecified"
            relative[basis].append(entry)
        else:
            undated.append(entry)

    absolute.sort(key=lambda row: datetime.fromisoformat(row["timestamp_utc"]))
    for rows in relative.values():
        rows.sort(key=lambda row: row["relative_time_ms"])

    relative_count = sum(len(rows) for rows in relative.values())
    assert len(events) == len(absolute) + relative_count + len(undated)

    return {
        "analysis_id": analysis["analysis_id"],
        "platform": analysis.get("platform"),
        "run_id": analysis.get("run_id"),
        "event_count": len(events),
        "absolute_events": absolute,
        "relative_events_by_basis": dict(relative),
        "undated_events": undated,
    }


def build_source_timeline(report, source, time_basis=None):
    events_by_analysis = defaultdict(list)
    for event in report["events"]:
        events_by_analysis[event["analysis_id"]].append(event)

    return {
        "source": source,
        "reported_time_basis": time_basis,
        "analyses": [
            build_analysis_timeline(analysis, events_by_analysis[analysis["analysis_id"]])
            for analysis in report["analyses"]
        ],
    }


def main():
    cases = []
    for name in ("custom", "sysinternals"):
        sandbox = load_evidence(SANDBOX_DIR / f"{name}_sandbox_evidence.json")
        endpoint = load_evidence(ENDPOINT_DIR / f"{name}_endpoint_evidence.json")
        report = json.loads(
            (FOLDER / f"{name}_correlation_results.json").read_text(encoding="utf-8-sig")
        )

        if not sandbox["case_id"] == endpoint["case_id"] == report["case_id"]:
            raise ValueError(f"Case ID mismatch for {name}.")

        identity = report.get("endpoint_sample_identity") or {}
        sources = [
            build_source_timeline(sandbox, "sandbox"),
            build_source_timeline(endpoint, "endpoint", identity.get("time_basis")),
        ]
        cases.append({"case_id": sandbox["case_id"], "sources": sources})

        for source in sources:
            for analysis in source["analyses"]:
                relative_count = sum(
                    len(rows) for rows in analysis["relative_events_by_basis"].values()
                )
                print(
                    f"{sandbox['case_id']} | {analysis['analysis_id']} | "
                    f"{analysis['event_count']} events | "
                    f"{len(analysis['absolute_events'])} absolute | "
                    f"{relative_count} relative | "
                    f"{len(analysis['undated_events'])} undated"
                )
        if identity.get("time_basis"):
            print(f"  Endpoint time basis: {identity['time_basis']}")

    output = FOLDER / "forensic_timeline.json"
    output.write_text(
        json.dumps({"cases": cases}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Saved: {output.name}")


if __name__ == "__main__":
    main()