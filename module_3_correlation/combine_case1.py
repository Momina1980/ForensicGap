import json
from collections import Counter
from pathlib import Path

from load_evidence import ENDPOINT, SANDBOX, load_evidence
from match_files import evidence_reference
from match_registry import registry_value_id


FOLDER = Path(__file__).resolve().parent


def main():
    sandbox = load_evidence(SANDBOX)
    endpoint = load_evidence(ENDPOINT)
    file_report = json.loads(
        (FOLDER / "custom_file_results.json").read_text(encoding="utf-8")
    )

    case_id = sandbox["case_id"]
    if endpoint["case_id"] != case_id or file_report["case_id"] != case_id:
        raise ValueError("The evidence and file results must belong to the same case.")

    file_results = {
        row["sandbox"]["event_id"]: row for row in file_report["results"]
    }

    endpoint_registry = {}
    for event in endpoint["events"]:
        if event["category"] == "registry":
            value_id = registry_value_id(event, "key_path")
            if value_id is not None:
                endpoint_registry.setdefault(value_id, []).append(event)

    results = []
    for event in sandbox["events"]:
        category = event["category"]
        if category == "filesystem":
            results.append({**file_results[event["event_id"]], "category": category})
            continue

        status = "Not evaluated"
        reason = "No matching rule has been implemented for this category."
        candidates = []
        if category == "registry":
            status = "Unverified"
            value_id = registry_value_id(event, "registry_key")
            if value_id is None:
                reason = "The exact-value rule requires separate key and value fields."
            else:
                candidates = endpoint_registry.get(value_id, [])
                reason = (
                    "An exact registry value candidate requires verification."
                    if candidates
                    else "No exact registry key and value candidate was found."
                )

        results.append({
            "category": category,
            "sandbox": evidence_reference(event),
            "status": status,
            "reason": reason,
            "endpoint_evidence": [],
            "endpoint_candidates": [evidence_reference(item) for item in candidates],
        })

    for row in results:
        if row["status"] == "Partially verified" and row["endpoint_evidence"]:
            row["confidence_score"] = 50
            row["confidence_reason"] = (
                "A file recovered in a separate endpoint run matched the "
                "experiment-relative path, supporting artifact presence."
            )
        elif row["status"] == "Unverified":
            row["confidence_score"] = 0
            row["confidence_reason"] = row["reason"]
        else:
            row["confidence_score"] = None
            row["confidence_reason"] = "No confidence score has been assigned."

    counts = dict(Counter(row["status"] for row in results))
    supporting_ids = {
        item["event_id"]
        for row in results
        for item in row["endpoint_evidence"]
    }
    report = {
        "case_id": case_id,
        "counts": counts,
        "distinct_supporting_endpoint_records": len(supporting_ids),
        "results": results,
    }

    output = FOLDER / "custom_correlation_results.json"
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Sandbox observations: {len(results)}")
    print(f"Status counts: {counts}")
    print(f"Distinct supporting endpoint records: {len(supporting_ids)}")
    print(f"Saved: {output.name}")


if __name__ == "__main__":
    main()