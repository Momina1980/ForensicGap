import json
from pathlib import Path

from load_evidence import ROOT, load_evidence


FOLDER = Path(__file__).resolve().parent
SANDBOX_DIR = ROOT / "module_1_sandbox/sandbox_parser/output"


def build_case_mapping(case_name):
    sandbox = load_evidence(
        SANDBOX_DIR / f"{case_name}_sandbox_evidence.json"
    )
    correlation = json.loads(
        (FOLDER / f"{case_name}_correlation_results.json")
        .read_text(encoding="utf-8-sig")
    )

    if sandbox["case_id"] != correlation["case_id"]:
        raise ValueError(f"Case ID mismatch for {case_name}.")

    results = {
        row["sandbox"]["event_id"]: row
        for row in correlation["results"]
    }
    techniques = {}
    mapped_event_ids = set()

    for event in sandbox["events"]:
        details = event.get("details") or {}
        seen_ids = set()

        for item in details.get("mitre_techniques") or []:
            technique_id = item["technique_id"]
            if technique_id in seen_ids:
                continue
            seen_ids.add(technique_id)

            event_id = event["event_id"]
            result = results[event_id]
            mapped_event_ids.add(event_id)

            technique = techniques.setdefault(technique_id, {
                "technique_id": technique_id,
                "technique_name": item.get("technique_name"),
                "sandbox_observations": [],
            })
            technique["sandbox_observations"].append({
                "sandbox_event_id": event_id,
                "behavior": event.get("target"),
                "mapping_source": details.get("mapping_source"),
                "source_file": event.get("source_file"),
                "source_locator": event.get("source_locator"),
                "correlation_status": result["status"],
                "endpoint_evidence": result.get("endpoint_evidence", []),
            })

    return {
        "case_id": sandbox["case_id"],
        "mapped_sandbox_observation_count": len(mapped_event_ids),
        "techniques": [techniques[key] for key in sorted(techniques)],
    }


def main():
    cases = [build_case_mapping(name) for name in ("custom", "sysinternals")]

    for case in cases:
        print(
            f"{case['case_id']} | "
            f"{case['mapped_sandbox_observation_count']} mapped observations | "
            f"{len(case['techniques'])} techniques"
        )
        for technique in case["techniques"]:
            rows = technique["sandbox_observations"]
            statuses = ", ".join(sorted({row["correlation_status"] for row in rows}))
            print(
                f"  {technique['technique_id']} | {technique['technique_name']} | "
                f"{len(rows)} observations | {statuses}"
            )

    output = FOLDER / "mitre_mapping_results.json"
    output.write_text(
        json.dumps({"cases": cases}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Saved: {output.name}")


if __name__ == "__main__":
    main()