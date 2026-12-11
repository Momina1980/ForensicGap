import json
from collections import Counter
from pathlib import Path


FOLDER = Path(__file__).resolve().parent
REPORT_NAMES = (
    "custom_correlation_results.json",
    "sysinternals_correlation_results.json",
)
GAP_STATUSES = {"Partially verified", "Unverified", "Not evaluated"}

def classify_gap(reason):
    """Label the limitation documented by the correlation rule."""
    if reason.startswith("A file was recovered at the same experiment-relative path"):
        return "partial_artifact_support"

    if reason.startswith(("No recovered endpoint file matched", "No exact ")):
        return "no_matching_endpoint_candidate"

    if reason.startswith((
        "The sandbox target has no recognizable",
        "The exact-value rule requires",
    )):
        return "missing_comparison_fields"

    if reason.startswith("The endpoint export has no comparable network"):
        return "no_comparable_endpoint_network_data"

    if "binary's identity remains unresolved" in reason:
        return "sample_identity_unresolved"

    if "supplies no parent PID" in reason:
        return "missing_process_attribution"

    if reason.startswith((
        "No matching rule has been implemented",
        "This is a sandbox-reported indicator",
    )):
        return "rule_coverage_limit"

    return "needs_review"

def summarize_case(report):
    rows = report["results"]
    counts = dict(Counter(row["status"] for row in rows))
    if counts != report["counts"]:
        raise ValueError(f"{report['case_id']} has inconsistent status counts.")

    groups = {}
    for row in rows:
        if row["status"] not in GAP_STATUSES:
            continue

        key = (row["category"], row["status"], row["reason"])
        groups.setdefault(key, []).append(row["sandbox"]["event_id"])

    return {
        "case_id": report["case_id"],
        "sandbox_observation_count": len(rows),
        "status_counts": counts,
        "endpoint_sample_identity": report.get("endpoint_sample_identity"),
        "network_coverage": report.get("network_coverage"),
        "gap_groups": [
            {
                "category": category,
                "status": status,
                "reason": reason,
                "gap_type": classify_gap(reason),
                "observation_count": len(event_ids),
                "sandbox_event_ids": event_ids,
            }
            for (category, status, reason), event_ids in groups.items()
        ],
    }


def main():
    cases = []
    for name in REPORT_NAMES:
        report = json.loads((FOLDER / name).read_text(encoding="utf-8-sig"))
        case = summarize_case(report)
        cases.append(case)
        print(f"{case['case_id']} | {case['sandbox_observation_count']} observations")
        print(f"  Status counts: {case['status_counts']}")
        print(f"  Gap groups: {len(case['gap_groups'])}")

    output = FOLDER / "evidence_gap_summary.json"
    output.write_text(
        json.dumps({"cases": cases}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Saved: {output.name}")


if __name__ == "__main__":
    main()