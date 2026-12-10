
import csv
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from endpoint_parser.utils.evidence_utils import (
    calculate_sha256,
    read_json,
    read_jsonl,
    write_json
)


PARSER_ROOT = Path(__file__).resolve().parents[1]

MODULE_ROOT = PARSER_ROOT.parent

CASES_ROOT = MODULE_ROOT / "cases"

OUTPUT_ROOT = MODULE_ROOT / "output"

INTERMEDIATE_ROOT = OUTPUT_ROOT / "intermediate"

CUSTOM_SHA256 = (
    "d7b75e23eae7a78c0141ad179b79ff2"
    "eca28b0ca750f1abf5cb1ed06314d7f8a"
)

CUSTOM_SAMPLE_NAME = "ForensicGap_Test.exe"

CUSTOM_SAMPLE_SIZE = 3552225

SYS_SHA256 = (
    "72e6d1728a546c2f3ee32c063ed09fa6"
    "ba8c46ac33b0dd2e354087c1ad26ef48"
)

SYS_SHA1 = (
    "fa1002b02fc5551e075ec44bb4ff9cc1"
    "3d563dcf"
)

SYS_MD5 = "d1a27b871a86c5371215f71885862cff"

SYS_SAMPLE_NAME = "SysInternals[1].exe"

EVENT_DEFAULTS = {
    "event_id": None,
    "analysis_id": None,
    "evidence_source": "endpoint",
    "category": "other",
    "action": "observed",
    "timestamp_utc": None,
    "relative_time_ms": None,
    "process_name": None,
    "process_id": None,
    "parent_process_id": None,
    "target": "",
    "observation_type": "artifact_metadata",
    "source_file": "",
    "source_locator": "",
    "details": {},
    "feature_ids": []
}


def clean(value):
    if value is None:
        return None

    text = str(value).strip()

    if text.casefold() in {
        "", "n/a", "na", "null", "none", "nan",
        "-", "--", "(null)", "(none)"
    }:
        return None

    return text


def get_value(row, aliases, default=None):
    if not row:
        return default

    alias_map = {}

    for key in row:
        normalized = str(key).strip().casefold()
        alias_map.setdefault(normalized, key)

    for alias in aliases:
        key = alias_map.get(alias.casefold())

        if key is None:
            continue

        value = clean(row.get(key))

        if value is not None:
            return value

    return default


def header_set(fieldnames):
    return {
        str(name).strip().casefold()
        for name in (fieldnames or [])
        if name is not None
    }


def has_header(fieldnames, aliases):
    headers = header_set(fieldnames)
    return any(alias.casefold() in headers for alias in aliases)


def has_all_headers(fieldnames, aliases):
    headers = header_set(fieldnames)
    return all(alias.casefold() in headers for alias in aliases)


def to_int(value):
    text = clean(value)

    if text is None:
        return None

    text = text.replace(",", "").strip()

    try:
        if text.casefold().startswith("0x"):
            number = int(text, 16)
        else:
            number = int(float(text))
    except (TypeError, ValueError):
        return None

    if number < 0:
        return None

    return number


def parse_relative_ms(value):
    text = clean(value)

    if text is None:
        return None

    text = text.replace(",", "")

    match = re.search(
        r"(\d+(?:\.\d+)?)\s*(ms|msec|millisecond|milliseconds|s|sec|second|seconds)?",
        text,
        re.IGNORECASE
    )

    if not match:
        return None

    number = float(match.group(1))

    unit = (match.group(2) or "ms").casefold()

    if unit in {"s", "sec", "second", "seconds"}:
        number *= 1000

    return max(0, int(number))


def parse_timestamp_utc(value, assume_utc=False):
    text = clean(value)

    if text is None:
        return None

    original = text

    normalized = re.sub(
        r"\s+UTC$", "", text, flags=re.IGNORECASE
    )

    explicit_zone = (
        normalized != original
        or normalized.endswith("Z")
        or bool(re.search(r"[+-]\d{2}:?\d{2}$", normalized))
    )

    normalized = re.sub(
        r"([+-]\d{2})(\d{2})$", r"\1:\2", normalized
    )

    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"

    normalized = re.sub(
        r"(\.\d{6})\d+", r"\1", normalized
    )

    parsed = None

    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        formats = [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y/%m/%d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S.%f",
            "%m/%d/%Y %H:%M:%S",
            "%m/%d/%Y %H:%M:%S.%f",
            "%m/%d/%Y %I:%M:%S %p",
            "%m/%d/%Y %I:%M:%S.%f %p",
            "%d/%m/%Y %H:%M:%S",
            "%d/%m/%Y %H:%M:%S.%f"
        ]

        for date_format in formats:
            try:
                parsed = datetime.strptime(
                    normalized, date_format
                )
                break
            except ValueError:
                continue

    if parsed is None:
        return None

    if parsed.tzinfo is None:
        if not (assume_utc or explicit_zone):
            return None

        parsed = parsed.replace(tzinfo=timezone.utc)

    else:
        parsed = parsed.astimezone(timezone.utc)

    return parsed.isoformat().replace("+00:00", "Z")


def read_csv_records(file_path):
    file_path = Path(file_path)

    try:
        with file_path.open("rb") as handle:
            lead = handle.read(4)
    except OSError as error:
        print(
            f"[WARN] Could not read CSV {file_path}: "
            f"{error}"
        )
        return [], []

    if lead.startswith((b"\xff\xfe", b"\xfe\xff")):
        encodings = ["utf-16", "utf-8-sig", "cp1252"]
    elif lead.startswith(b"\xef\xbb\xbf"):
        encodings = ["utf-8-sig", "cp1252", "utf-16"]
    elif b"\x00" in lead:
        encodings = ["utf-16", "utf-8-sig", "cp1252"]
    else:
        encodings = ["utf-8-sig", "cp1252", "utf-16"]

    last_error = None

    for encoding in encodings:
        try:
            with file_path.open(
                "r", encoding=encoding, newline=""
            ) as handle:

                reader = csv.DictReader(handle)

                fieldnames = [
                    str(name).strip()
                    for name in (reader.fieldnames or [])
                    if name is not None
                ]

                if not fieldnames:
                    return [], []

                records = []

                for row in reader:
                    cleaned = {}

                    for key, value in row.items():
                        if key is None:
                            continue

                        cleaned[str(key).strip()] = value

                    records.append(
                        (reader.line_num, cleaned)
                    )

                return fieldnames, records

        except (UnicodeDecodeError, csv.Error) as error:
            last_error = error
            continue

    print(
        f"[WARN] Could not read CSV {file_path}: "
        f"{last_error}"
    )

    return [], []


def read_json_records(file_path):
    file_path = Path(file_path)

    if file_path.suffix.casefold() == ".jsonl":
        data = read_jsonl(file_path)
    else:
        data = read_json(file_path)

    if isinstance(data, list):
        return data

    if isinstance(data, dict):
        for key in [
            "Events", "events", "Records", "records",
            "Data", "data", "Items", "items"
        ]:
            value = data.get(key)

            if isinstance(value, list):
                return value

        return [data]

    return []


def safe_read_text(file_path):
    file_path = Path(file_path)

    for encoding in ["utf-8-sig", "utf-16", "cp1252"]:
        try:
            return file_path.read_text(encoding=encoding)
        except (UnicodeDecodeError, UnicodeError):
            continue

    return file_path.read_text(
        encoding="utf-8", errors="replace"
    )


def list_files(root, patterns=("*.csv",)):
    root = Path(root)

    if not root.is_dir():
        return []

    found = []

    for pattern in patterns:
        found.extend(root.rglob(pattern))

    return sorted({
        path.resolve()
        for path in found
        if path.is_file()
        and not path.name.startswith("~$")
        and path.name != ".gitkeep"
    })


def dedupe_files(files):
    return sorted({
        Path(path).resolve()
        for path in files
        if Path(path).is_file()
    })


def source_relative(case_root, file_path):
    try:
        return Path(file_path).resolve().relative_to(
            Path(case_root).resolve()
        ).as_posix()
    except ValueError:
        return Path(file_path).name


def normalize_case1_path(value):
    text = (
        str(value or "")
        .strip()
        .strip('"')
        .replace("\\", "/")
        .lower()
    )

    return re.sub(
        r"fg_run_\d+_\d+",
        "fg_run_<run_id>",
        text
    )


def normalize_case2_path(value):
    return (
        str(value or "")
        .strip()
        .strip('"')
        .replace("/", "\\")
        .casefold()
    )


def normalize_text(value):
    return " ".join(
        str(value or "").casefold().split()
    )


def event_group_key(event):
    details = event.get("details") or {}

    normalized_target = (
        details.get("normalized_target")
        or normalize_text(event.get("target"))
    )

    return (
        event.get("category"),
        event.get("action"),
        normalized_target,
        event.get("timestamp_utc"),
        event.get("process_name"),
        event.get("process_id"),
        clean(details.get("sha1")),
        clean(details.get("sha256")),
        clean(details.get("program_id")),
        clean(details.get("key_path")),
        clean(details.get("value_name")),
        clean(details.get("recorded_sha256"))
    )


def grouped_event_count(events):
    return len({
        event_group_key(event)
        for event in events
    })


def amcache_identity_evidence(events):
    matches = []

    for event in events:
        details = event.get("details") or {}

        if event.get("action") != "amcache_entry_observed":
            continue

        sha1 = clean(details.get("sha1"))

        if (
            sha1 is None
            or sha1.casefold() != SYS_SHA1.casefold()
        ):
            continue

        matches.append({
            "source_file": event.get("source_file"),
            "name": clean(details.get("name")),
            "path": clean(details.get("full_path")),
            "sha1": sha1
        })

    return {
        "amcache_sha1": SYS_SHA1 if matches else None,
        "reference_sha1": SYS_SHA1,
        "sha1_matches_reference": bool(matches),
        "matched_record_count": len(matches),
        "source_files": sorted({
            match["source_file"]
            for match in matches
            if match["source_file"]
        }),
        "limitation": (
            "Amcache SHA-1 supports the reference identity "
            "assessment but is not an independent in-image "
            "SHA-256 verification."
        )
    }


def extract_run_id(value):
    match = re.search(
        r"FG_Run_\d+_\d+",
        str(value or ""),
        re.IGNORECASE
    )

    return match.group(0) if match else None


def sha256_text(text):
    return hashlib.sha256(
        str(text).encode("utf-8")
    ).hexdigest()


def file_modified_utc(file_path):
    try:
        return datetime.fromtimestamp(
            Path(file_path).stat().st_mtime,
            timezone.utc
        ).isoformat().replace("+00:00", "Z")
    except OSError:
        return None


def load_case_metadata(case_root):
    case_root = Path(case_root)

    candidates = [
        case_root / "collection_metadata.json",
        case_root / "reference" / "collection_metadata.json",
        case_root / "exports" / "collection_metadata.json"
    ]

    metadata = {}

    for candidate in candidates:
        if not candidate.is_file():
            continue

        try:
            loaded = read_json(candidate)
        except (OSError, ValueError, json.JSONDecodeError):
            print(
                f"[WARN] Could not read metadata: "
                f"{candidate}"
            )
            continue

        if isinstance(loaded, dict):
            metadata.update(loaded)

    return metadata


def metadata_assumes_utc(metadata):
    if not isinstance(metadata, dict):
        return False

    for key in [
        "assume_utc",
        "timestamps_are_utc",
        "timestamp_utc"
    ]:
        value = metadata.get(key)

        if isinstance(value, bool) and value:
            return True

        if isinstance(value, str) and value.strip().casefold() in {
            "true", "yes", "1"
        }:
            return True

    for key in [
        "timezone", "time_zone", "time zone",
        "clock", "clock_timezone"
    ]:
        value = clean(metadata.get(key))

        if value is None:
            continue

        normalized = value.casefold()

        if any(
            token in normalized
            for token in [
                "utc", "gmt", "zulu",
                "coordinated universal time"
            ]
        ):
            return True

    for key in [
        "utc_offset", "utc offset",
        "timezone_offset", "time_zone_offset"
    ]:
        value = clean(metadata.get(key))

        if value is None:
            continue

        normalized = value.casefold().replace(" ", "")

        if normalized in {
            "0", "+0", "-0", "00:00",
            "+00:00", "-00:00", "z",
            "utc", "gmt"
        }:
            return True

    return False


def get_tool_version(metadata, tool_name):
    tools = (
        metadata.get("tool_versions")
        or metadata.get("tools")
        or {}
    )

    if isinstance(tools, dict):
        for name, version in tools.items():
            if str(name).casefold() == tool_name.casefold():
                return clean(version)

    if isinstance(tools, list):
        for item in tools:
            if not isinstance(item, dict):
                continue

            name = clean(
                item.get("name")
                or item.get("tool")
            )

            if (
                name
                and name.casefold() == tool_name.casefold()
            ):
                return clean(item.get("version"))

    return None


def collect_tool_versions(events, metadata):
    tools = {}

    def add(name, version):
        name = clean(name)

        if name is None:
            return

        tools.setdefault(name, set())

        version = clean(version)

        if version is not None:
            tools[name].add(version)

    metadata_tools = (
        metadata.get("tool_versions")
        or metadata.get("tools")
        or {}
    )

    if isinstance(metadata_tools, dict):
        for name, version in metadata_tools.items():
            add(name, version)

    elif isinstance(metadata_tools, list):
        for item in metadata_tools:
            if isinstance(item, dict):
                add(
                    item.get("name") or item.get("tool"),
                    item.get("version")
                )

    for event in events:
        details = event.get("details") or {}

        add(
            details.get("tool"),
            details.get("tool_version")
        )

    return {
        name: sorted(versions)
        for name, versions in sorted(tools.items())
    }


def _truthy(value):
    if isinstance(value, bool):
        return value

    if value is None:
        return False

    return str(value).strip().casefold() in {
        "true", "yes", "1", "verified"
    }


def _identity_status_from_record(record, reference_sha256):
    if not isinstance(record, dict):
        return None

    lower_map = {
        str(key).strip().casefold(): value
        for key, value in record.items()
    }

    sha256 = clean(
        get_value(
            record,
            ["sha256", "sha_256", "hash_sha256"]
        )
    )

    status = clean(
        get_value(
            record,
            ["verification_status", "verificationstatus",
             "identity_status", "status", "result",
             "sample_identity_verification",
             "verification"]
        )
    )

    verified_flag = any(
        _truthy(lower_map.get(key))
        for key in [
            "verified", "is_verified",
            "sha256_verified", "in_image_verified"
        ]
    )

    if status is not None and status.casefold() in {
        "verified", "in_image_verified", "match",
        "matched", "true", "yes"
    }:
        verified_flag = True

    if not verified_flag:
        return None

    if sha256 is None:
        return None

    if sha256.casefold() != reference_sha256.casefold():
        return None

    return {
        "status": "verified",
        "sha256": sha256,
        "source": None
    }


def sample_identity_status(case_name, case_root):
    case_root = Path(case_root)

    reference_sha256 = (
        CUSTOM_SHA256
        if case_name == "custom"
        else SYS_SHA256
    )

    default_status = (
        "approved_reference_hash"
        if case_name == "custom"
        else "unverified_reference_hash"
    )

    verified_status = (
        "verified_in_vm_hash"
        if case_name == "custom"
        else "verified_in_image_hash"
    )

    metadata = load_case_metadata(case_root)

    metadata_identity = (
        metadata.get("sample_identity_verification")
        or metadata.get("sample_identity")
    )

    if isinstance(metadata_identity, dict):
        result = _identity_status_from_record(
            metadata_identity, reference_sha256
        )

        if result:
            result["source"] = "collection_metadata.json"
            return {
                "status": verified_status,
                "source": result["source"],
                "sha256": result["sha256"],
                "reference_sha256": reference_sha256,
                "verification_basis": "verified_metadata"
            }

    if isinstance(metadata_identity, str):
        if metadata_identity.casefold() in {
            "verified", "in_image_verified",
            "in_vm_verified",
            "verified_in_image_hash",
            "verified_in_vm_hash"
        }:
            metadata_sha256 = clean(
                metadata.get("sample_sha256")
                or metadata.get("sha256")
            )

            if (
                metadata_sha256
                and metadata_sha256.casefold()
                == reference_sha256.casefold()
            ):
                return {
                    "status": verified_status,
                    "source": "collection_metadata.json",
                    "sha256": metadata_sha256,
                    "reference_sha256": reference_sha256,
                    "verification_basis": "verified_metadata"
                }

    patterns = [
        "sample_identity*.json",
        "sample_identity*.csv",
        "*identity*verification*.json",
        "*identity*verification*.csv"
    ]

    candidates = []

    for pattern in patterns:
        candidates.extend(case_root.rglob(pattern))

    for candidate in dedupe_files(candidates):
        relative = source_relative(case_root, candidate)

        try:
            if candidate.suffix.casefold() == ".json":
                records = read_json_records(candidate)
            else:
                _, rows = read_csv_records(candidate)
                records = [
                    row for _, row in rows
                ]
        except (OSError, ValueError, json.JSONDecodeError):
            continue

        for record in records:
            result = _identity_status_from_record(
                record, reference_sha256
            )

            if result:
                return {
                    "status": verified_status,
                    "source": relative,
                    "sha256": result["sha256"],
                    "reference_sha256": reference_sha256,
                    "verification_basis": "verified_identity_export"
                }

    return {
        "status": default_status,
        "source": None,
        "sha256": reference_sha256,
        "reference_sha256": reference_sha256,
        "verification_basis": (
            "approved_reference"
            if case_name == "custom"
            else "unverified_reference"
        )
    }


def ground_truth_files(case_root):
    return dedupe_files(
        Path(case_root).rglob("ground_truth.jsonl")
    )


def make_event(
    event_id,
    analysis_id,
    category,
    action,
    target,
    observation_type,
    source_file,
    source_locator,
    details=None,
    timestamp_utc=None,
    relative_time_ms=None,
    process_name=None,
    process_id=None,
    parent_process_id=None,
    feature_ids=None
):
    return {
        "event_id": event_id,
        "analysis_id": analysis_id,
        "evidence_source": "endpoint",
        "category": category,
        "action": action,
        "target": str(target or ""),
        "timestamp_utc": timestamp_utc,
        "relative_time_ms": relative_time_ms,
        "process_name": process_name,
        "process_id": process_id,
        "parent_process_id": parent_process_id,
        "observation_type": observation_type,
        "source_file": source_file,
        "source_locator": source_locator,
        "details": details or {},
        "feature_ids": list(feature_ids or [])
    }


def ensure_event_keys(event):
    for key, default in EVENT_DEFAULTS.items():
        if key in event:
            continue

        if isinstance(default, list):
            event[key] = list(default)
        elif isinstance(default, dict):
            event[key] = dict(default)
        else:
            event[key] = default

    if not isinstance(event.get("details"), dict):
        event["details"] = {}

    if not isinstance(event.get("feature_ids"), list):
        event["feature_ids"] = []

    if event.get("evidence_source") is None:
        event["evidence_source"] = "endpoint"

    return event


def event_sort_key(event):
    timestamp = event.get("timestamp_utc") or ""

    relative = event.get("relative_time_ms")

    return (
        timestamp == "",
        timestamp,
        relative if relative is not None else 10**18,
        event.get("source_file") or "",
        event.get("source_locator") or "",
        event.get("event_id") or ""
    )


def assign_event_ids(events, prefix, width=4):
    ordered = sorted(
        (ensure_event_keys(event) for event in events),
        key=event_sort_key
    )

    for index, event in enumerate(ordered, start=1):
        event["event_id"] = (
            f"{prefix}{index:0{width}d}"
        )

    return ordered


def write_intermediate(filename, events):
    write_json(
        INTERMEDIATE_ROOT / filename,
        events
    )
