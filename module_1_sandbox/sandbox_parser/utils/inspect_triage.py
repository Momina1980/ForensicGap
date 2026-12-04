
from pathlib import Path
from pypdf import PdfReader

from sandbox_parser.utils.evidence_utils import (
    read_text
)


BASE = (
    Path(__file__).resolve().parents[2]
    / "sandbox_reports"
    / "custom_executable"
    / "triage_windows10"
)

OUTPUT = (
    Path(__file__).resolve().parents[1]
    / "output"
)


print("=" * 65)
print("ForensicGap - Triage Report Inspection")
print("=" * 65)


# Inspect PDF report

reports = list(
    (BASE / "reports").glob("*.pdf")
)

if len(reports) != 1:
    raise ValueError(
        f"Expected one PDF report, found {len(reports)}"
    )

report = reports[0]

reader = PdfReader(report)

print("\n--- PDF INFORMATION ---")

print("Report:", report.name)
print("Total pages:", len(reader.pages))

pages = []

for index, page in enumerate(reader.pages, start=1):

    text = page.extract_text() or ""

    pages.append(
        f"\n--- PAGE {index} ---\n{text}"
    )

    print(
        f"Page {index}: "
        f"{len(text)} characters"
    )


full_text = "\n".join(pages)

pdf_output = (
    OUTPUT
    / "triage_report_extracted_text.txt"
)

pdf_output.write_text(
    full_text,
    encoding="utf-8"
)

print("\n--- PDF EXTRACTED TEXT ---")

print(full_text[:18000])


# Inspect process activity records

process_file = (
    BASE
    / "logs"
    / "Triage_Windows10_Process_Events.txt"
)

print("\n--- PROCESS LOG INSPECTION ---")

if process_file.is_file():

    process_text = read_text(process_file)

    print("File:", process_file.name)

    print(
        "Total characters:",
        len(process_text)
    )

    print(
        "Total lines:",
        len(process_text.splitlines())
    )

    print("\n--- PROCESS LOG CONTENT ---")

    print(process_text)

else:

    print("Process log unavailable")


# Inspect available memory evidence

print("\n--- MEMORY EVIDENCE ---")

for dump in sorted(
    (BASE / "memory").glob("*.dmp")
):

    print(
        dump.name,
        "| Size:",
        dump.stat().st_size,
        "bytes"
    )


print("\n--- INSPECTION COMPLETE ---")

print(
    "PDF characters extracted:",
    len(full_text)
)

print("Extracted report saved to:")
print(pdf_output)

print("=" * 65)
