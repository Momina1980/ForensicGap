import json
from collections import Counter
from pathlib import Path

from load_evidence import ENDPOINT, SANDBOX, endpoint_identity_metadata, load_evidence
from match_files import compare_files, evidence_reference
from match_registry import registry_value_id
from verdict_rules import evaluate_registry_write, verified_sample_hash


FOLDER = Path(__file__).resolve().parent


def main():
    sandbox = load_evidence(SANDBOX)
    endpoint = load_evidence(ENDPOINT)
    file_results = {
        row["sandbox"]["event_id"]: row for row in compare_files(sandbox, endpoint)
    }
    case_id = sandbox["case_id"]
    identity = endpoint_identity_metadata("custom", endpoint)
    sample_hash = verified_sample_hash(sandbox, endpoint, identity)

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
        evidence = []
        if category == "registry":
            status = "Unverified"
            value_id = registry_value_id(event, "registry_key")
            if value_id is None:
                reason = "The exact-value rule requires separate key and value fields."
            else:
                candidates = endpoint_registry.get(value_id, [])
                if candidates:
                    status, reason, evidence = evaluate_registry_write(event, candidates, sample_hash)
                else:
                    reason = "No exact registry key and value candidate was found."

        results.append({
            "category": category,
            "sandbox": evidence_reference(event),
            "status": status,
            "reason": reason,
            "endpoint_evidence": evidence,
            "endpoint_candidates": [evidence_reference(item) for item in candidates],
        })

    for row in results:
        if row["status"] == "Partially verified" and row["endpoint_evidence"]:
            row["confidence_score"] = 50
            row["confidence_reason"] = (
                "A file recovered in a separate endpoint run matched the "
                "experiment-relative path, supporting artifact presence."
            )
        elif row["status"] in {"Verified", "Contradicted"}:
            row["confidence_score"] = 100
            row["confidence_reason"] = row["reason"]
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
        "endpoint_sample_identity": identity,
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