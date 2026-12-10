
import csv
import hashlib
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from endpoint_parser import (
    build_custom_endpoint_evidence,
    build_endpoint_evidence_summary,
    build_sysinternals_endpoint_evidence
)
from endpoint_parser.utils.evidence_utils import read_json


CUSTOM_SHA256 = (
    "d7b75e23eae7a78c0141ad179b79ff2"
    "eca28b0ca750f1abf5cb1ed06314d7f8a"
)

SYS_SHA256 = (
    "72e6d1728a546c2f3ee32c063ed09fa6"
    "ba8c46ac33b0dd2e354087c1ad26ef48"
)

SYS_SHA1 = (
    "fa1002b02fc5551e075ec44bb4ff9cc1"
    "3d563dcf"
)

SYS_MD5 = "d1a27b871a86c5371215f71885862cff"


def write_csv(file_path, fieldnames, rows):
    file_path = Path(file_path)
    file_path.parent.mkdir(parents=True, exist_ok=True)

    with file_path.open(
        "w", encoding="utf-8", newline=""
    ) as handle:
        writer = csv.DictWriter(
            handle, fieldnames=fieldnames
        )
        writer.writeheader()
        writer.writerows(rows)


def write_json(file_path, data):
    file_path = Path(file_path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(
        json.dumps(data, indent=4),
        encoding="utf-8"
    )


def write_text(file_path, text):
    file_path = Path(file_path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(text, encoding="utf-8")


def sha256_file(file_path):
    digest = hashlib.sha256()

    with Path(file_path).open("rb") as handle:
        for block in iter(
            lambda: handle.read(65536), b""
        ):
            digest.update(block)

    return digest.hexdigest()


def write_inventory(case_root):
    case_root = Path(case_root)
    inventory = case_root / "Evidence_SHA256_Inventory.csv"

    files = sorted(
        path
        for path in case_root.rglob("*")
        if path.is_file()
        and path != inventory
        and path.name != ".gitkeep"
    )

    write_csv(
        inventory,
        ["File", "SHA256", "SizeBytes"],
        [
            {
                "File": path.relative_to(
                    case_root
                ).as_posix(),
                "SHA256": sha256_file(path),
                "SizeBytes": str(path.stat().st_size)
            }
            for path in files
        ]
    )

    return inventory


def make_custom_dirs(case_root):
    for relative in [
        "raw/procmon",
        "raw/evtx",
        "raw/registry",
        "raw/filesystem",
        "raw/filesystem/experiments/FG_Run_123_1234",
        "raw/memory",
        "raw/browser",
        "raw/persistence",
        "exports",
        "screenshots",
        "reference"
    ]:
        (Path(case_root) / relative).mkdir(
            parents=True, exist_ok=True
        )


def make_sysinternals_dirs(case_root):
    for relative in [
        "raw/evtx",
        "raw/registry",
        "raw/filesystem",
        "raw/browser",
        "raw/persistence",
        "exports",
        "screenshots"
    ]:
        (Path(case_root) / relative).mkdir(
            parents=True, exist_ok=True
        )


def build_custom_case(case_root):
    case_root = Path(case_root)
    make_custom_dirs(case_root)

    write_json(
        case_root / "collection_metadata.json",
        {
            "timezone": "UTC+00:00",
            "utc_offset": "+00:00",
            "tool_versions": {
                "Process Monitor": "4.01",
                "MFTECmd": "0.9.0",
                "AmcacheParser": "1.5.0",
                "AppCompatCacheParser": "1.5.0",
                "Registry Explorer / RECmd": "2024.1",
                "Browser Export": "1.0",
                "Scheduled Task Export": "1.0",
                "ForensicGap Memory Export": "1.0"
            }
        }
    )

    write_csv(
        case_root / "raw/procmon/events.csv",
        [
            "Time of Day", "Process Name", "PID",
            "Parent PID", "Operation", "Path",
            "Result", "Detail", "Event Class"
        ],
        [
            {
                "Time of Day": "1/2/2026 3:04:05.1234567 PM",
                "Process Name": "ForensicGap_Test.exe",
                "PID": "1234",
                "Parent PID": "1000",
                "Operation": "Process Create",
                "Path": r"C:\Windows\System32\calc.exe",
                "Result": "SUCCESS",
                "Detail": (
                    r"PID: 4321, Image: "
                    r"C:\Windows\System32\calc.exe"
                ),
                "Event Class": "Process"
            },
            {
                "Time of Day": "1/2/2026 3:04:06.1234567 PM",
                "Process Name": "ForensicGap_Test.exe",
                "PID": "1234",
                "Parent PID": "1000",
                "Operation": "WriteFile",
                "Path": (
                    r"C:\Users\test\experiments"
                    r"\FG_Run_123_1234\FG_ArtifactVault"
                    r"\Operation_BlueTrace.txt"
                ),
                "Result": "SUCCESS",
                "Detail": "Offset: 0, Length: 10",
                "Event Class": "File System"
            },
            {
                "Time of Day": "1/2/2026 3:04:06.5000000 PM",
                "Process Name": "ForensicGap_Test.exe",
                "PID": "1234",
                "Parent PID": "1000",
                "Operation": "WriteFile",
                "Path": (
                    r"C:\Users\test\experiments"
                    r"\FG_Run_123_1234\FG_ArtifactVault"
                    r"\Project_Nebula_Report.txt"
                ),
                "Result": "SUCCESS",
                "Detail": "Offset: 0, Length: 20",
                "Event Class": "File System"
            },
            {
                "Time of Day": "1/2/2026 3:04:06.7500000 PM",
                "Process Name": "ForensicGap_Test.exe",
                "PID": "1234",
                "Parent PID": "1000",
                "Operation": "TCP Connect",
                "Path": "10.0.0.1:443",
                "Result": "SUCCESS",
                "Detail": (
                    "10.0.0.1:443 -> 10.0.0.2:49152"
                ),
                "Event Class": "Network"
            },
            {
                "Time of Day": "1/2/2026 3:04:07.1234567 PM",
                "Process Name": "ForensicGap_Test.exe",
                "PID": "1234",
                "Parent PID": "1000",
                "Operation": "RegSetValue",
                "Path": (
                    r"HKCU\Software\ForensicGap\BlueTrace"
                    r"\FG_Run_123_1234\ExperimentStatus"
                ),
                "Result": "SUCCESS",
                "Detail": (
                    "Type: REG_SZ, Data: "
                    "BlueTrace_Completed"
                ),
                "Event Class": "Registry"
            },
            {
                "Time of Day": "1/2/2026 3:04:07.2500000 PM",
                "Process Name": "ForensicGap_Test.exe",
                "PID": "1234",
                "Parent PID": "1000",
                "Operation": "RegSetValue",
                "Path": (
                    r"HKCU\Software\ForensicGap\BlueTrace"
                    r"\FG_Run_123_1234\TemporaryMarker"
                ),
                "Result": "SUCCESS",
                "Detail": "Type: REG_DWORD, Data: 1",
                "Event Class": "Registry"
            }
        ]
    )

    write_csv(
        case_root / "raw/evtx/sysmon.csv",
        [
            "UtcTime", "EventID", "Image", "ProcessId",
            "ParentProcessId", "CommandLine",
            "TargetFilename", "TargetObject",
            "DestinationIp", "DestinationPort", "Channel"
        ],
        [
            {
                "UtcTime": "2026-01-02 15:04:05.123",
                "EventID": "1",
                "Image": r"C:\Users\test\ForensicGap_Test.exe",
                "ProcessId": "1234",
                "ParentProcessId": "1000",
                "CommandLine": "ForensicGap_Test.exe comprehensive",
                "TargetFilename": "",
                "TargetObject": "",
                "DestinationIp": "",
                "DestinationPort": "",
                "Channel": (
                    "Microsoft-Windows-Sysmon/Operational"
                )
            },
            {
                "UtcTime": "2026-01-02 15:04:06.123",
                "EventID": "11",
                "Image": r"C:\Users\test\ForensicGap_Test.exe",
                "ProcessId": "1234",
                "ParentProcessId": "1000",
                "CommandLine": "",
                "TargetFilename": (
                    r"C:\Users\test\experiments"
                    r"\FG_Run_123_1234\FG_ArtifactVault"
                    r"\Operation_BlueTrace.txt"
                ),
                "TargetObject": "",
                "DestinationIp": "",
                "DestinationPort": "",
                "Channel": (
                    "Microsoft-Windows-Sysmon/Operational"
                )
            },
            {
                "UtcTime": "2026-01-02 15:04:07.123",
                "EventID": "13",
                "Image": r"C:\Users\test\ForensicGap_Test.exe",
                "ProcessId": "1234",
                "ParentProcessId": "1000",
                "CommandLine": "",
                "TargetFilename": "",
                "TargetObject": (
                    r"HKCU\Software\ForensicGap\BlueTrace"
                    r"\FG_Run_123_1234\ExperimentStatus"
                ),
                "DestinationIp": "",
                "DestinationPort": "",
                "Channel": (
                    "Microsoft-Windows-Sysmon/Operational"
                )
            },
            {
                "UtcTime": "2026-01-02 15:04:07.500",
                "EventID": "3",
                "Image": r"C:\Users\test\ForensicGap_Test.exe",
                "ProcessId": "1234",
                "ParentProcessId": "1000",
                "CommandLine": "",
                "TargetFilename": "",
                "TargetObject": "",
                "DestinationIp": "10.0.0.1",
                "DestinationPort": "443",
                "Channel": (
                    "Microsoft-Windows-Sysmon/Operational"
                )
            }
        ]
    )

    write_csv(
        case_root / "raw/filesystem/mft.csv",
        [
            "EntryNumber", "SequenceNumber", "InUse",
            "ParentEntryNumber", "ParentPath", "FileName",
            "Extension", "FileSize", "FullPath",
            "LastModified0x10", "Created0x10"
        ],
        [
            {
                "EntryNumber": "1",
                "SequenceNumber": "1",
                "InUse": "TRUE",
                "ParentEntryNumber": "0",
                "ParentPath": ".",
                "FileName": "FG_ArtifactVault",
                "Extension": "",
                "FileSize": "0",
                "FullPath": (
                    r"C:\Users\test\experiments"
                    r"\FG_Run_123_1234\FG_ArtifactVault"
                ),
                "LastModified0x10": (
                    "2026-01-02 15:04:05.123"
                ),
                "Created0x10": "2026-01-02 15:04:04.123"
            },
            {
                "EntryNumber": "2",
                "SequenceNumber": "1",
                "InUse": "TRUE",
                "ParentEntryNumber": "1",
                "ParentPath": (
                    r"C:\Users\test\experiments"
                    r"\FG_Run_123_1234\FG_ArtifactVault"
                ),
                "FileName": "Operation_BlueTrace.txt",
                "Extension": ".txt",
                "FileSize": "10",
                "FullPath": (
                    r"C:\Users\test\experiments"
                    r"\FG_Run_123_1234\FG_ArtifactVault"
                    r"\Operation_BlueTrace.txt"
                ),
                "LastModified0x10": (
                    "2026-01-02 15:04:06.123"
                ),
                "Created0x10": "2026-01-02 15:04:05.123"
            }
        ]
    )

    write_csv(
        case_root / "raw/filesystem/prefetch.csv",
        [
            "ExecutableName", "SourceFilename", "LastRun",
            "RunCount", "Size", "Version", "SourceCreated"
        ],
        [
            {
                "ExecutableName": "ForensicGap_Test.exe",
                "SourceFilename": (
                    r"C:\Windows\Prefetch"
                    r"\FORENSICGAP_TEST.EXE-123.pf"
                ),
                "LastRun": "2026-01-02 15:04:05.123",
                "RunCount": "1",
                "Size": "3552225",
                "Version": "1.7.0",
                "SourceCreated": "2026-01-02 15:04:00.123"
            }
        ]
    )

    write_csv(
        case_root / "raw/filesystem/amcache.csv",
        [
            "EntryType", "ProgramId", "Name", "FullPath",
            "SHA1", "SHA256", "Version", "LinkDate"
        ],
        [
            {
                "EntryType": "File",
                "ProgramId": "{abc}",
                "Name": "ForensicGap_Test.exe",
                "FullPath": r"C:\Users\test\ForensicGap_Test.exe",
                "SHA1": (
                    "fa1002b02fc5551e075ec44bb4ff9cc1"
                    "3d563dcf"
                ),
                "SHA256": CUSTOM_SHA256,
                "Version": "1.7.0",
                "LinkDate": "2026-01-02 15:00:00.123"
            }
        ]
    )

    experiment_root = (
        case_root
        / "raw/filesystem/experiments/FG_Run_123_1234"
    )

    write_json(
        experiment_root / "Experiment_Profile.json",
        {
            "run_id": "FG_Run_123_1234",
            "started_utc": "2026-01-02T15:04:00Z",
            "elapsed_ms": 7000,
            "emulator_version": "1.7.0",
            "features": [
                "F01", "F04", "F06", "F10", "F11",
                "F12", "F15", "F19", "F21", "F24", "F25"
            ]
        }
    )

    write_json(
        experiment_root / "Experiment_Summary.json",
        {
            "run_id": "FG_Run_123_1234",
            "status": "completed",
            "elapsed_ms": 7000,
            "summary_timestamp_utc": "2026-01-02T15:04:08Z",
            "process_id": 5551
        }
    )

    artifact = experiment_root / "Operation_BlueTrace.txt"
    write_text(artifact, "test")

    write_text(
        experiment_root / "BlueTrace_Archived.txt",
        "archived"
    )
    write_text(
        experiment_root / "Project_Nebula_Report.txt",
        "nebula"
    )
    archive = (
        experiment_root / "Nebula_Evidence_Archive.txt.gz"
    )
    write_text(archive, "nebula archive")
    archive_hash = sha256_file(archive)

    write_text(
        experiment_root / "Integrity_Before.txt",
        "No changes recorded\n"
    )
    write_text(
        experiment_root / "Integrity_After.txt",
        "Changed\n"
    )
    before_hash = sha256_file(
        experiment_root / "Integrity_Before.txt"
    )
    after_hash = sha256_file(
        experiment_root / "Integrity_After.txt"
    )
    write_text(
        experiment_root / "Integrity_Manifest.txt",
        (
            "Before file: Integrity_Before.txt\n"
            f"Before SHA256: {before_hash}\n"
            "\n"
            "After file: Integrity_After.txt\n"
            f"After SHA256: {after_hash}\n"
            "\n"
            f"Archive SHA256: {archive_hash}\n"
        )
    )
    write_text(
        experiment_root / "AI_Generated_Analysis.txt",
        "mock analysis"
    )
    write_text(
        experiment_root / "AI_Decision_Provenance.txt",
        "mock provenance"
    )
    write_json(
        experiment_root / "AI_Prompt_Trace.json",
        {
            "simulation": True,
            "external_api_called": False,
            "run_id": "FG_Run_123_1234",
            "prompt": "mock"
        }
    )
    write_text(
        experiment_root / "ground_truth.jsonl",
        '{"feature": "F01"}\n'
    )

    write_text(
        case_root / "raw/registry/run_key.reg",
        (
            "Windows Registry Editor Version 5.00\n"
            "\n"
            "[HKEY_CURRENT_USER\\Software\\Microsoft"
            "\\Windows\\CurrentVersion\\Run]\n"
            '"ForensicGapTest"='
            '"C:\\\\Users\\\\test\\\\ForensicGap_Test.exe"\n'
            "\n"
            "[HKEY_CURRENT_USER\\Software\\ForensicGap"
            "\\BlueTrace\\FG_Run_123_1234]\n"
            '"ExperimentStatus"="BlueTrace_Completed"\n'
            '"TemporaryMarker"=dword:00000001\n'
        )
    )

    write_csv(
        case_root / "exports/browser_history.csv",
        [
            "Date/Time", "URL", "Title", "Visit Count",
            "Web Browser", "User"
        ],
        [
            {
                "Date/Time": "2026-01-02 15:05:00.000",
                "URL": "http://example.com/forensicgap",
                "Title": "ForensicGap Browser Evidence",
                "Visit Count": "2",
                "Web Browser": "Edge",
                "User": "test"
            }
        ]
    )

    write_csv(
        case_root / "exports/scheduled_tasks.csv",
        [
            "TaskName", "TaskPath", "Command", "Arguments",
            "Author", "Enabled", "Trigger", "Date"
        ],
        [
            {
                "TaskName": "ForensicGapTestTask",
                "TaskPath": (
                    r"\ForensicGap\BlueTrace"
                    r"\ForensicGapTestTask"
                ),
                "Command": (
                    r"C:\Users\test\ForensicGap_Test.exe"
                ),
                "Arguments": "comprehensive",
                "Author": "test",
                "Enabled": "TRUE",
                "Trigger": "ONLOGON",
                "Date": "2026-01-02 15:00:00.000"
            }
        ]
    )

    write_csv(
        case_root / "raw/memory/memory_markers.csv",
        ["ProcessName", "PID", "Marker", "Timestamp"],
        [
            {
                "ProcessName": "ForensicGap_Test.exe",
                "PID": "1234",
                "Marker": (
                    "FG_Nebula_Memory_Marker_2026_"
                    "BlueTrace"
                ),
                "Timestamp": "2026-01-02 15:04:08.000"
            }
        ]
    )

    write_inventory(case_root)


def build_sysinternals_case(case_root):
    case_root = Path(case_root)
    make_sysinternals_dirs(case_root)

    write_json(
        case_root / "collection_metadata.json",
        {
            "tool_versions": {
                "EvtxECmd": "2024.1",
                "MFTECmd": "0.9.0",
                "PECmd": "1.0",
                "AmcacheParser": "1.5.0",
                "AppCompatCacheParser": "1.5.0",
                "Autopsy / FTK Imager": "4.21",
                "Registry Explorer / RECmd": "2024.1",
                "Scheduled Task Export": "1.0",
                "Service Export": "1.0"
            }
        }
    )

    write_csv(
        case_root / "raw/evtx/evtxecmd.csv",
        [
            "TimeCreated", "EventID", "Channel",
            "Provider", "Computer", "PayloadData1",
            "PayloadData2"
        ],
        [
            {
                "TimeCreated": "2020-01-01 12:00:00.000",
                "EventID": "1",
                "Channel": (
                    "Microsoft-Windows-Sysmon/Operational"
                ),
                "Provider": "Microsoft-Windows-Sysmon",
                "Computer": "DESKTOP",
                "PayloadData1": (
                    r"Image: C:\Users\test"
                    r"\SysInternals.exe"
                ),
                "PayloadData2": "ProcessId: 1234"
            }
        ]
    )

    write_csv(
        case_root / "raw/filesystem/mft.csv",
        [
            "EntryNumber", "SequenceNumber", "InUse",
            "ParentEntryNumber", "ParentPath", "FileName",
            "Extension", "FileSize", "FullPath",
            "LastModified0x10", "Created0x10"
        ],
        [
            {
                "EntryNumber": "1",
                "SequenceNumber": "1",
                "InUse": "TRUE",
                "ParentEntryNumber": "0",
                "ParentPath": ".",
                "FileName": "SysInternals.exe",
                "Extension": ".exe",
                "FileSize": "1000",
                "FullPath": (
                    r"C:\Users\test\Downloads"
                    r"\SysInternals.exe"
                ),
                "LastModified0x10": (
                    "2020-01-01 12:00:00.000"
                ),
                "Created0x10": "2020-01-01 11:00:00.000"
            }
        ]
    )

    write_csv(
        case_root / "raw/filesystem/prefetch.csv",
        [
            "ExecutableName", "SourceFilename", "LastRun",
            "RunCount", "Size", "Version"
        ],
        [
            {
                "ExecutableName": "SYSINTERNALS.EXE",
                "SourceFilename": (
                    r"C:\Windows\Prefetch"
                    r"\SYSINTERNALS.EXE-123.pf"
                ),
                "LastRun": "2020-01-01 12:00:00.000",
                "RunCount": "1",
                "Size": "1000",
                "Version": "1.0"
            }
        ]
    )

    write_csv(
        case_root / "raw/filesystem/amcache.csv",
        [
            "EntryType", "ProgramId", "Name", "FullPath",
            "SHA1", "SHA256"
        ],
        [
            {
                "EntryType": "File",
                "ProgramId": "{x}",
                "Name": "SysInternals.exe",
                "FullPath": (
                    r"C:\Users\test\Downloads"
                    r"\SysInternals.exe"
                ),
                "SHA1": SYS_SHA1,
                "SHA256": SYS_SHA256
            }
        ]
    )

    write_csv(
        case_root / "raw/filesystem/shimcache.csv",
        [
            "AppName", "AppPath", "LastModified",
            "LastUpdate", "Executed", "Source"
        ],
        [
            {
                "AppName": "SysInternals.exe",
                "AppPath": (
                    r"C:\Users\test\Downloads"
                    r"\SysInternals.exe"
                ),
                "LastModified": "2020-01-01 12:00:00.000",
                "LastUpdate": "2020-01-01 12:01:00.000",
                "Executed": "TRUE",
                "Source": "SYSTEM"
            }
        ]
    )

    write_csv(
        case_root / "raw/registry/registry.csv",
        [
            "HivePath", "KeyPath", "ValueName",
            "ValueType", "ValueData",
            "LastWriteTimestamp"
        ],
        [
            {
                "HivePath": "SYSTEM",
                "KeyPath": (
                    r"HKLM\SYSTEM\CurrentControlSet"
                    r"\Services\SysInternals"
                ),
                "ValueName": "ImagePath",
                "ValueType": "REG_EXPAND_SZ",
                "ValueData": (
                    r"C:\Windows\SysInternals.exe"
                ),
                "LastWriteTimestamp": (
                    "2020-01-01 12:00:00.000"
                )
            }
        ]
    )

    write_text(
        case_root / "raw/registry/run_key.reg",
        (
            "Windows Registry Editor Version 5.00\n"
            "\n"
            "[HKEY_CURRENT_USER\\Software\\Microsoft"
            "\\Windows\\CurrentVersion\\Run]\n"
            '"SysInternals"="C:\\\\Users\\\\test'
            '\\\\Downloads\\\\SysInternals.exe"\n'
        )
    )

    write_csv(
        case_root / "raw/browser/history.csv",
        [
            "Date/Time", "URL", "Title", "Visit Count",
            "Web Browser", "User"
        ],
        [
            {
                "Date/Time": "2020-01-01 12:00:00.000",
                "URL": "http://example.com",
                "Title": "Example",
                "Visit Count": "1",
                "Web Browser": "Chrome",
                "User": "test"
            }
        ]
    )

    write_text(
        case_root / "raw/filesystem/hosts",
        (
            "127.0.0.1 localhost\n"
            "10.0.0.1 malicious.example\n"
        )
    )

    write_csv(
        case_root / "exports/sample_identity.csv",
        [
            "Name", "Path", "SHA256", "SHA1",
            "MD5", "Verified", "VerificationStatus"
        ],
        [
            {
                "Name": "SysInternals.exe",
                "Path": (
                    r"C:\Users\test\Downloads"
                    r"\SysInternals.exe"
                ),
                "SHA256": SYS_SHA256,
                "SHA1": SYS_SHA1,
                "MD5": SYS_MD5,
                "Verified": "TRUE",
                "VerificationStatus": "verified"
            }
        ]
    )

    write_csv(
        case_root / "exports/scheduled_tasks.csv",
        [
            "TaskName", "TaskPath", "Command", "Arguments",
            "Author", "Enabled", "Trigger", "Date"
        ],
        [
            {
                "TaskName": "SysInternalsTask",
                "TaskPath": (
                    r"\SysInternals\SysInternalsTask"
                ),
                "Command": (
                    r"C:\Users\test\Downloads"
                    r"\SysInternals.exe"
                ),
                "Arguments": "-accepteula",
                "Author": "test",
                "Enabled": "TRUE",
                "Trigger": "ONLOGON",
                "Date": "2020-01-01 12:00:00.000"
            }
        ]
    )

    write_csv(
        case_root / "exports/services.csv",
        [
            "ServiceName", "DisplayName", "ImagePath",
            "StartType", "State", "Account"
        ],
        [
            {
                "ServiceName": "SysInternalsSvc",
                "DisplayName": "SysInternals Service",
                "ImagePath": (
                    r"C:\Windows\SysInternals.exe"
                ),
                "StartType": "AUTO_START",
                "State": "RUNNING",
                "Account": "LocalSystem"
            }
        ]
    )

    write_inventory(case_root)


def build_empty_case(case_root, case_name):
    if case_name == "custom":
        make_custom_dirs(case_root)
    else:
        make_sysinternals_dirs(case_root)


def run_custom_builder(case_root, output_root):
    output_root = Path(output_root)

    with patch.object(
        build_custom_endpoint_evidence,
        "CASE_ROOT",
        Path(case_root)
    ), patch.object(
        build_custom_endpoint_evidence,
        "OUTPUT",
        output_root
    ), redirect_stdout(io.StringIO()):
        build_custom_endpoint_evidence.main()

    return read_json(
        output_root / "custom_endpoint_evidence.json"
    )


def run_sys_builder(case_root, output_root):
    output_root = Path(output_root)

    with patch.object(
        build_sysinternals_endpoint_evidence,
        "CASE_ROOT",
        Path(case_root)
    ), patch.object(
        build_sysinternals_endpoint_evidence,
        "OUTPUT",
        output_root
    ), redirect_stdout(io.StringIO()):
        build_sysinternals_endpoint_evidence.main()

    return read_json(
        output_root
        / "sysinternals_endpoint_evidence.json"
    )


def run_summary(root, output_root):
    root = Path(root)
    output_root = Path(output_root)

    config = {
        name: dict(values)
        for name, values in (
            build_endpoint_evidence_summary.CASE_CONFIG.items()
        )
    }

    config["custom"]["evidence_file"] = (
        output_root / "custom_endpoint_evidence.json"
    )
    config["sysinternals"]["evidence_file"] = (
        output_root
        / "sysinternals_endpoint_evidence.json"
    )

    with patch.object(
        build_endpoint_evidence_summary,
        "ROOT",
        root
    ), patch.object(
        build_endpoint_evidence_summary,
        "CASES_ROOT",
        root / "cases"
    ), patch.object(
        build_endpoint_evidence_summary,
        "OUTPUT",
        output_root
    ), patch.object(
        build_endpoint_evidence_summary,
        "CASE_CONFIG",
        config
    ), redirect_stdout(io.StringIO()):
        build_endpoint_evidence_summary.main()

    return read_json(
        output_root / "endpoint_evidence_summary.json"
    )


def run_all_builders(root):
    root = Path(root)
    output_root = root / "output"

    custom = run_custom_builder(
        root / "cases" / "custom", output_root
    )
    sysinternals = run_sys_builder(
        root / "cases" / "sysinternals", output_root
    )
    summary = run_summary(root, output_root)

    return custom, sysinternals, summary
