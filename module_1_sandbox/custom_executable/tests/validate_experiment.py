
import json
import hashlib
import gzip
import winreg

from pathlib import Path
from datetime import datetime, timezone


PROJECT = Path(__file__).resolve().parent.parent
EXPERIMENTS = PROJECT / "experiments"

EXPECTED_COUNTS = {
    "basic": 23,
    "advanced": 35,
    "comprehensive": 38
}

REQUIRED_FIELDS = {
    "schema_version",
    "event_id",
    "run_id",
    "sequence",
    "timestamp_utc",
    "process_name",
    "process_id",
    "process_path",
    "evidence_source",
    "feature_id",
    "category",
    "action",
    "target",
    "artifact_name",
    "artifact_path",
    "source_path",
    "destination_path",
    "registry_key",
    "details",
    "file_size_bytes",
    "error_code",
    "success"
}


def load_json(path):
    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


def load_jsonl(path):
    return [
        json.loads(line)
        for line in path.read_text(
            encoding="utf-8-sig"
        ).splitlines()
        if line.strip()
    ]


def sha256(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def timestamp(value):
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )


def validate(run_dir):

    results = []

    def check(test_id, name, condition, details=""):

        result = {
            "test_id": test_id,
            "test_name": name,
            "status": "PASS" if condition else "FAIL",
            "details": str(details)
        }

        results.append(result)

        print(
            f"[{result['status']}] "
            f"{test_id} - {name}"
        )

    def skip(test_id, name, reason):

        results.append({
            "test_id": test_id,
            "test_name": name,
            "status": "SKIP",
            "details": reason
        })

        print(f"[SKIP] {test_id} - {name}")

    profile_data = load_json(
        run_dir / "Experiment_Profile.json"
    )

    summary = load_json(
        run_dir / "Experiment_Summary.json"
    )

    profile = profile_data["profile"]

    run_id = run_dir.name

    vault = run_dir / "FG_ArtifactVault"

    advanced = vault / "Advanced_Evidence"

    print("\nRun ID:", run_id)
    print("Profile:", profile)

    # V01: Valid JSONL

    try:
        events = load_jsonl(
            run_dir / "ground_truth.jsonl"
        )

        valid_json = (
            bool(events)
            and all(isinstance(e, dict) for e in events)
        )

    except Exception as error:

        events = []
        valid_json = False
        print(error)

    check(
        "V01", "Valid JSONL records",
        valid_json
    )

    # V02: Required fields

    check(
        "V02", "Required evidence fields",
        bool(events) and all(
            REQUIRED_FIELDS.issubset(event.keys())
            for event in events
        )
    )

    # V03: Unique event IDs

    ids = [
        event.get("event_id")
        for event in events
    ]

    check(
        "V03", "Unique event IDs",
        bool(ids) and None not in ids
        and len(ids) == len(set(ids))
    )

    # V04: Event sequence

    sequences = [
        event.get("sequence")
        for event in events
    ]

    check(
        "V04", "Continuous sequence numbers",
        bool(events) and sequences == list(
            range(1, len(events) + 1)
        )
    )

    # V05: Consistent run identifiers

    check(
        "V05", "Consistent run IDs",
        bool(events)
        and all(
            event.get("run_id") == run_id
            for event in events
        )
        and summary.get("run_id") == run_id
        and profile_data.get("run_id") == run_id
    )

    # V06: Chronological timestamps

    try:
        times = [
            timestamp(event["timestamp_utc"])
            for event in events
        ]

        chronological = (
            bool(times) and times == sorted(times)
        )

    except Exception:
        chronological = False

    check(
        "V06", "Chronological timestamps",
        chronological
    )

    # V07: Profile event counts

    expected = EXPECTED_COUNTS.get(profile)

    check(
        "V07", "Expected profile event count",
        len(events) == expected,
        f"Expected: {expected}; Actual: {len(events)}"
    )

    # V08: Successful operations

    successful = sum(
        event.get("success") is True
        for event in events
    )

    failed = sum(
        event.get("success") is False
        for event in events
    )

    check(
        "V08", "All recorded operations successful",
        bool(events) and successful == len(events)
    )

    # V09: Summary consistency

    check(
        "V09", "Experiment summary consistency",
        summary.get("total_events") == len(events)
        and summary.get("successful_events") == successful
        and summary.get("failed_events") == failed
        and summary.get("profile") == profile
    )

    # V10: Filesystem artifacts

    original = vault / "Operation_BlueTrace.txt"
    archived = vault / "BlueTrace_Archived.txt"

    check(
        "V10", "Expected core files exist",
        original.is_file()
        and archived.is_file()
    )

    # V11: Copied file integrity

    copies_match = (
        original.is_file()
        and archived.is_file()
        and sha256(original) == sha256(archived)
    )

    check(
        "V11", "Original and archived file hashes match",
        copies_match
    )

    # V12: Temporary files and rename result

    check(
        "V12", "Temporary file and replica absent",
        not (vault / "FG_TemporaryTrace.txt").exists()
        and not (vault / "BlueTrace_Replica.txt").exists()
        and archived.is_file()
        and any(
            e.get("action") == "temporary_file_deleted"
            and e.get("success") is True
            for e in events
        )
    )

    # V13 and V14: Advanced evidence

    if profile != "basic":

        before = advanced / "Integrity_Before.txt"
        after = advanced / "Integrity_After.txt"

        manifest = advanced / "Integrity_Manifest.txt"

        compressed = (
            advanced / "Nebula_Evidence_Archive.txt.gz"
        )

        document = advanced / "Project_Nebula_Report.txt"

        try:
            manifest_text = manifest.read_text()

            before_hash = sha256(before)
            after_hash = sha256(after)
            archive_hash = sha256(compressed)

            manifest_valid = (
                before_hash != after_hash
                and f"Before SHA256: {before_hash}"
                in manifest_text
                and f"After SHA256: {after_hash}"
                in manifest_text
                and f"Archive SHA256: {archive_hash}"
                in manifest_text
            )

        except Exception:
            manifest_valid = False

        check(
            "V13", "SHA-256 manifest verification",
            manifest_valid
        )

        try:
            compressed_content = gzip.decompress(
                compressed.read_bytes()
            )

            archive_valid = (
                compressed_content
                == document.read_bytes()
            )

        except Exception:
            archive_valid = False

        check(
            "V14", "Compressed document integrity",
            archive_valid
        )

    else:

        skip("V13", "SHA-256 manifest", "Basic profile")

        skip("V14", "Compressed document", "Basic profile")

    # V15: AI provenance consistency

    if profile == "comprehensive":

        try:
            prompt = load_json(
                advanced / "AI_Prompt_Trace.json"
            )

            request_id = prompt["request_id"]

            generated = (
                advanced / "AI_Generated_Analysis.txt"
            ).read_text()

            decision = (
                advanced / "AI_Decision_Provenance.txt"
            ).read_text()

            ai_valid = (
                bool(request_id)
                and prompt.get("run_id") == run_id
                and prompt.get("simulation") is True
                and prompt.get("external_api_called") is False
                and request_id in generated
                and request_id in decision
                and run_id in generated
                and run_id in decision
            )

        except Exception:
            ai_valid = False

        check(
            "V15", "AI request and provenance consistency",
            ai_valid
        )

    else:

        skip(
            "V15", "AI provenance consistency",
            "AI simulation disabled for this profile"
        )

    # V16: Correct profile-specific evidence

    ai_files = [
        advanced / "AI_Prompt_Trace.json",
        advanced / "AI_Generated_Analysis.txt",
        advanced / "AI_Decision_Provenance.txt"
    ]

    if profile == "basic":

        profile_valid = not advanced.exists()

    elif profile == "advanced":

        profile_valid = (
            advanced.is_dir()
            and not any(p.exists() for p in ai_files)
        )

    else:

        profile_valid = all(
            p.is_file() for p in ai_files
        )

    check(
        "V16", "Profile-specific artifacts",
        profile_valid
    )

    # V17: Read-only registry verification

    registry_path = (
        "Software\\ForensicGap\\BlueTrace\\"
        + run_id
    )

    try:

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            registry_path,
            0,
            winreg.KEY_READ
        ) as key:

            status, value_type = winreg.QueryValueEx(
                key, "ExperimentStatus"
            )

            try:
                winreg.QueryValueEx(
                    key, "TemporaryMarker"
                )

                marker_absent = False

            except FileNotFoundError:
                marker_absent = True

            registry_valid = (
                status == "BlueTrace_Completed"
                and value_type == winreg.REG_SZ
                and marker_absent
            )

    except OSError:
        registry_valid = False

    check(
        "V17", "Registry final state",
        registry_valid
    )

    # V18: Child process records

    child_events = [
        event for event in events
        if event.get("feature_id") == "F02"
    ]

    actions = {
        event.get("action")
        for event in child_events
        if event.get("success") is True
    }

    check(
        "V18", "Child process records",
        {
            "child_process_created",
            "child_process_id",
            "parent_process_id"
        }.issubset(actions)
    )

    # Generate validation reports

    passed = sum(
        result["status"] == "PASS"
        for result in results
    )

    failures = sum(
        result["status"] == "FAIL"
        for result in results
    )

    skipped = sum(
        result["status"] == "SKIP"
        for result in results
    )

    report = {
        "validation_version": "1.0",
        "run_id": run_id,
        "profile": profile,
        "timestamp_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_tests": len(results),
        "passed": passed,
        "failed": failures,
        "skipped": skipped,
        "overall_status": (
            "PASS" if failures == 0 else "FAIL"
        ),
        "tests": results
    }

    json_report = run_dir / "Validation_Report.json"

    json_report.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    text_report = run_dir / "Validation_Report.txt"

    lines = [
        "FORENSICGAP VALIDATION REPORT",
        "=" * 45,
        f"Run ID: {run_id}",
        f"Profile: {profile}",
        ""
    ]

    for result in results:

        lines.append(
            f"[{result['status']}] "
            f"{result['test_id']} - "
            f"{result['test_name']}"
        )

        if result["details"]:
            lines.append(
                f"  {result['details']}"
            )

    lines.extend([
        "",
        f"Total tests: {len(results)}",
        f"Passed: {passed}",
        f"Failed: {failures}",
        f"Skipped: {skipped}",
        f"Overall: {report['overall_status']}"
    ])

    text_report.write_text(
        "\n".join(lines),
        encoding="utf-8"
    )

    print("\n=================================")
    print("Passed:", passed)
    print("Failed:", failures)
    print("Skipped:", skipped)
    print("Overall:", report["overall_status"])
    print("Reports saved:", run_dir)
    print("=================================")

    return failures == 0


if __name__ == "__main__":

    candidates = [
        path for path in EXPERIMENTS.iterdir()
        if path.is_dir()
        and (path / "Experiment_Summary.json").exists()
        and (path / "Experiment_Profile.json").exists()
    ]

    if not candidates:
        raise SystemExit(
            "No compatible experiments found."
        )

    latest = max(
        candidates,
        key=lambda path: path.stat().st_mtime
    )

    success = validate(latest)

    raise SystemExit(0 if success else 1)
