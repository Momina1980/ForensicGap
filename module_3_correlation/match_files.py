import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from load_evidence import ENDPOINT, SANDBOX, load_evidence, require_matching_recorded_hashes


RUN_PATH = re.compile(
    r"(?:^|/)experiments/FG_Run_\d+_\d+/(.+)",
    re.IGNORECASE,
)


def experiment_relative_path(target):
    if not isinstance(target, str):
        return None

    match = RUN_PATH.fullmatch(target.replace("\\", "/")) if "/" not in target and "\\" not in target else None
    if match is None:
        match = RUN_PATH.search(target.replace("\\", "/"))
    return match.group(1).casefold() if match else None


def evidence_reference(event):
    return {
        "event_id": event["event_id"],
        "analysis_id": event.get("analysis_id"),
        "action": event.get("action"),
        "target": event.get("target"),
        "source_file": event.get("source_file"),
        "source_locator": event.get("source_locator"),
    }


def compare_files(sandbox, endpoint):
    require_matching_recorded_hashes(sandbox, endpoint)

    if sandbox["case_id"] != endpoint["case_id"]:
        raise ValueError("The sandbox and endpoint case IDs differ.")

    recovered_files = defaultdict(list)
    for event in endpoint["events"]:
        target = event.get("target")
        path = experiment_relative_path(target)
        if path and event.get("source_locator") == "file" and target == event.get("source_file"):
            recovered_files[path].append(event)

    results = []
    for event in sandbox["events"]:
        if event["category"] != "filesystem":
            continue

        path = experiment_relative_path(event.get("target"))
        matches = recovered_files.get(path, [])

        if matches:
            status = "Partially verified"
            reason = (
                "A file was recovered at the same experiment-relative path "
                "in the endpoint run. This supports file presence across runs. "
                "The modification and the process responsible remain unresolved."
            )
        elif path is None:
            status = "Unverified"
            reason = "The sandbox target has no recognizable experiment-relative path."
        else:
            status = "Unverified"
            reason = "No recovered endpoint file matched the experiment-relative path."

        results.append({
            "sandbox": evidence_reference(event),
            "experiment_relative_path": path,
            "status": status,
            "reason": reason,
            "endpoint_evidence": [evidence_reference(match) for match in matches],
        })

    return results


def main():
    sandbox = load_evidence(SANDBOX)
    results = compare_files(sandbox, load_evidence(ENDPOINT))
    counts = dict(Counter(result["status"] for result in results))
    output = Path(__file__).with_name("custom_file_results.json")
    output.write_text(
        json.dumps({"case_id": sandbox["case_id"], "counts": counts, "results": results},
                   indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Filesystem observations evaluated: {len(results)}")
    print(f"Status counts: {counts}")
    print(f"Saved: {output.name}")


if __name__ == "__main__":
    main()