import json
import re
from collections import Counter
from pathlib import Path

from load_evidence import ROOT, endpoint_identity_metadata, load_evidence
from match_files import evidence_reference
from match_registry import registry_value_id
from verdict_rules import (
    endpoint_only_rows,
    evaluate_registry_write,
    network_keys,
    verified_sample_hash,
)


SANDBOX_PATH = (
    ROOT / "module_1_sandbox/sandbox_parser/output/sysinternals_sandbox_evidence.json"
)
ENDPOINT_PATH = (
    ROOT / "module_2_endpoint/output/sysinternals_endpoint_evidence.json"
)

SAMPLE_NAME = re.compile(
    r"(?<![\w.-])sysinternals(?:\[1\])?\.exe(?![\w.])",
    re.IGNORECASE,
)
ARTIFACT_TYPES = {
    "appcompatflags compatibility assistant store": "Compatibility Assistant",
    "userassist executables": "UserAssist",
    "bam": "BAM",
}


def collect_candidates(events):
    """Collect endpoint references to the sample name and group repeated exports."""
    candidates = []
    artifact_groups = {}

    for event in events:
        details = event.get("details") or {}
        raw = details.get("raw_record") or {}
        source = (event.get("source_file") or "").replace("\\", "/").casefold()
        description = (details.get("description") or "").casefold()

        artifact = ARTIFACT_TYPES.get(description)
        if source.startswith("exports/amcache/"):
            artifact = "Amcache"
        if artifact is None:
            continue

        fields = (
            event.get("target"),
            details.get("value_name"),
            details.get("value_data"),
            raw.get("FullPath"),
        )
        if not any(SAMPLE_NAME.search(str(value or "")) for value in fields):
            continue

        candidate = {
            **evidence_reference(event),
            "artifact_type": artifact,
            # These tools report execution time separately from key last-write time.
            "execution_time_reported": (
                raw.get("ValueData2") if artifact in {"UserAssist", "BAM"} else None
            ),
            "registry_key_last_write_utc": details.get("key_last_write_utc"),
            "amcache_sha1": raw.get("SHA1") if artifact == "Amcache" else None,
        }
        candidates.append(candidate)

        # Group identical raw records while preserving each export reference.
        comparable_fields = {
            key: value for key, value in raw.items()
            if key != "PluginDetailFile"
        }
        group_key = (
            artifact,
            json.dumps(comparable_fields, sort_keys=True)
            if comparable_fields else event["event_id"],
        )
        group = artifact_groups.setdefault(
            group_key,
            {"artifact_type": artifact, "export_records": []},
        )
        group["export_records"].append(candidate)

    return candidates, list(artifact_groups.values())


def compare_registry(event, endpoint_registry):
    """Step 25: look up an exact registry key and value name."""
    details = event.get("details") or {}

    # Case 2 stores the sandbox key in target and the value name in details.
    # Expose both fields in the format expected by the shared matcher.
    sandbox_record = {
        "details": {
            "key_path": event.get("target"),
            "value_name": details.get("value_name"),
        },
    }
    value_id = registry_value_id(sandbox_record, "key_path")
    if value_id is None:
        return [], [], "The sandbox record lacks a usable registry key or value name."

    records = endpoint_registry.get(value_id, [])
    matches = []
    for endpoint_event in records:
        endpoint_details = endpoint_event.get("details") or {}
        matches.append({
            **evidence_reference(endpoint_event),
            "observation_type": endpoint_event.get("observation_type"),
            "sandbox_value_data": details.get("value_data"),
            "endpoint_value_data": endpoint_details.get("value_data"),
        })

    if matches:
        return records, matches, (
            "The registry key and value name match. Review the operation, "
            "value data, and process attribution before verifying the write."
        )

    return [], [], (
        "No exact key and value name candidate was found among endpoint "
        "registry records with an explicit comparable key and value name."
    )


def normalize_file_path(value):
    return str(value or "").strip().replace("/", "\\").casefold()


def compare_filesystem(event, endpoint_files):
    """Compare full paths and look for the two known ZIP filename variants."""
    sandbox_path = normalize_file_path(event.get("target"))
    if not sandbox_path:
        return [], "The sandbox observation has no usable file path."

    zip_names = {"hex2dec.zip", "hex2dec[1].zip"}
    sandbox_name = sandbox_path.rsplit("\\", 1)[-1]
    matches = []

    for endpoint_event in endpoint_files:
        endpoint_path = normalize_file_path(endpoint_event.get("target"))
        details = endpoint_event.get("details") or {}
        endpoint_names = {
            endpoint_path.rsplit("\\", 1)[-1],
            normalize_file_path(details.get("file_name")).rsplit("\\", 1)[-1],
        }

        if endpoint_path == sandbox_path:
            match_type = "exact_path"
        elif sandbox_name in zip_names and endpoint_names & zip_names:
            match_type = "zip_filename"
        else:
            continue

        matches.append({
            **evidence_reference(endpoint_event),
            "match_type": match_type,
            "observation_type": endpoint_event.get("observation_type"),
        })

    if matches:
        return matches, (
            "A file candidate was found. Its source and recorded operation "
            "need review before verifying the sandbox observation."
        )

    reason = "No exact path candidate was found in the endpoint filesystem export."
    if sandbox_name in zip_names:
        reason += " The ZIP filename search also returned no candidates."
    return [], reason

def main():
    sandbox = load_evidence(SANDBOX_PATH)
    endpoint = load_evidence(ENDPOINT_PATH)
    if sandbox["case_id"] != endpoint["case_id"]:
        raise ValueError("The sandbox and endpoint case IDs differ.")

    identity = endpoint_identity_metadata("sysinternals", endpoint)
    sample_hash = verified_sample_hash(sandbox, endpoint, identity)
    candidates, artifact_groups = collect_candidates(endpoint["events"])

    # Step 25: index endpoint registry values once by normalized key and value name.
    endpoint_registry = {}
    for event in endpoint["events"]:
        if event["category"] == "registry":
            value_id = registry_value_id(event, "key_path")
            if value_id is not None:
                endpoint_registry.setdefault(value_id, []).append(event)

    network_rows = [event for event in endpoint["events"] if event["category"] == "network"]
    network_index = {}
    comparable_network_rows = 0
    for event in network_rows:
        keys = network_keys(event)
        if keys:
            comparable_network_rows += 1
        for key in keys:
            network_index.setdefault(key, []).append(event)
    comparable_types = {field for field, _ in network_index}
    network_reason = (
        "The endpoint export has no comparable network destination or DNS query fields."
        if not network_index else
        "The endpoint export contains comparable network destination or DNS query fields."
    )

    endpoint_files = [
        event for event in endpoint["events"]
        if event["category"] == "filesystem"
    ]

    results = []
    for event in sandbox["events"]:
        if event["category"] == "filesystem":
            file_candidates, reason = compare_filesystem(event, endpoint_files)
            results.append({
                "category": "filesystem",
                "sandbox": evidence_reference(event),
                "status": "Unverified",
                "reason": reason,
                "confidence_score": None if file_candidates else 0,
                "endpoint_evidence": [],
                "endpoint_candidates": file_candidates,
            })
            continue

        # Step 25: evaluate registry writes before the sample-process rule.
        if event["category"] == "registry" and event.get("action") == "write":
            records, registry_candidates, reason = compare_registry(event, endpoint_registry)
            status, evidence = "Unverified", []
            if records:
                status, reason, evidence = evaluate_registry_write(event, records, sample_hash)
            results.append({
                "category": "registry",
                "sandbox": evidence_reference(event),
                "status": status,
                "reason": reason,
                "confidence_score": 100 if evidence else (None if registry_candidates else 0),
                "endpoint_evidence": evidence,
                "endpoint_candidates": registry_candidates,
            })
            continue

        if event["category"] == "network":
            keys = network_keys(event)
            comparable = any(field in comparable_types for field, _ in keys)
            matches = {
                candidate["event_id"]: candidate
                for key in keys
                for candidate in network_index.get(key, [])
            }
            reason = network_reason
            if network_index:
                reason = "The sandbox observation lacks a comparable network identifier."
                if comparable:
                    reason = (
                        "A network identifier matches; process attribution and the operation need review."
                        if matches else "No comparable endpoint destination or DNS query matched."
                    )
            results.append({
                "category": "network",
                "sandbox": evidence_reference(event),
                "status": "Unverified" if comparable else "Not evaluated",
                "reason": reason,
                "confidence_score": 0 if comparable and not matches else None,
                "endpoint_evidence": [],
                "endpoint_candidates": [evidence_reference(item) for item in matches.values()],
            })
            continue

        is_sample_process = (
            event["category"] == "process"
            and SAMPLE_NAME.fullmatch(event.get("process_name") or "") is not None
        )

        # Explain which evidence or comparison is missing for each category.
        unevaluated_reasons = {
            "process": (
                "The sandbox labels this as another process and supplies no "
                "parent PID. The current rule cannot link it to SysInternals."
            ),
            "behavioral_indicator": (
                "This is a sandbox-reported indicator. It requires a "
                "behavior-specific comparison with endpoint evidence."
            ),
        }

        results.append({
            "category": event["category"],
            "sandbox": evidence_reference(event),
            "status": "Unverified" if is_sample_process else "Not evaluated",
            "reason": (
                "Endpoint artifacts were checked by name and source. "
                + (
                    "Sample identity is supported by documented SHA-256 provenance; "
                    "these name-based artifacts still require operation verification."
                    if sample_hash else "The historical endpoint binary's identity remains unresolved."
                )
                if is_sample_process
                else unevaluated_reasons.get(
                    event["category"],
                    "The current matching rules do not cover this observation.",
                )
            ),
            "confidence_score": 0 if is_sample_process else None,
            "endpoint_evidence": [],
            "endpoint_candidates": candidates if is_sample_process else [],
        })

    counts = dict(Counter(row["status"] for row in results))
    report = {
        "case_id": sandbox["case_id"],
        "sample_identity_status": identity["status"],
        "endpoint_sample_identity": identity,
        "counts": counts,
        "endpoint_candidate_record_count": len(candidates),
        "distinct_candidate_artifact_count": len(artifact_groups),
        "candidate_artifact_groups": artifact_groups,
        "network_coverage": {
            "endpoint_network_labeled_rows": len(network_rows),
            "endpoint_rows_with_destination_or_query": comparable_network_rows,
            "reason": network_reason,
        },
        "endpoint_only_results": endpoint_only_rows(
            sandbox["events"], network_rows, sample_hash
        ),
        "results": results,
    }

    output = Path(__file__).with_name("sysinternals_correlation_results.json")
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Sandbox observations: {len(results)}")
    print(f"Status counts: {counts}")
    print(f"Endpoint sample-name candidate records: {len(candidates)}")
    print(f"Distinct sample-name candidate artifacts: {len(artifact_groups)}")
    print(f"Saved: {output.name}")

    # Step 25: show the candidate count for each registry write in the terminal.
    for row in results:
        if row["category"] == "registry" and row["sandbox"]["action"] == "write":
            print(
                f"{row['sandbox']['event_id']} | {row['status']} | "
                f"Registry candidates: {len(row['endpoint_candidates'])}"
            )


if __name__ == "__main__":
    main()