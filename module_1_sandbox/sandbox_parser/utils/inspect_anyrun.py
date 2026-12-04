
from pathlib import Path
from bs4 import BeautifulSoup

BASE = (
    Path(__file__).resolve().parents[2]
    / "sandbox_reports"
    / "custom_executable"
    / "anyrun_windows10"
    / "reports"
)

reports = list(BASE.glob("*.report.html"))

if len(reports) != 1:
    raise ValueError(
        f"Expected one HTML report, found {len(reports)}"
    )

report = reports[0]

soup = BeautifulSoup(
    report.read_bytes(),
    "html.parser"
)

print("=" * 65)
print("ForensicGap - ANY.RUN Report Inspection")
print("=" * 65)

print(f"\nReport: {report.name}")

print("\n--- REPORT TITLE ---")

print(
    soup.title.get_text(strip=True)
    if soup.title else "Unavailable"
)

print("\n--- REPORT HEADINGS ---")

for heading in soup.find_all(
    ["h1", "h2", "h3", "h4", "h5"]
):
    text = heading.get_text(" ", strip=True)

    if text:
        print(text)

print("\n--- TABLE STRUCTURE ---")

tables = soup.find_all("table")

print(f"Total tables: {len(tables)}")

for index, table in enumerate(tables, start=1):

    rows = table.find_all("tr")

    print(f"\nTable {index} | Rows: {len(rows)}")

    for row in rows[:3]:

        cells = row.find_all(["th", "td"])

        print(
            " | ".join(
                cell.get_text(" ", strip=True)
                for cell in cells
            )[:500]
        )

print("\n--- EMBEDDED JSON ---")

for script in soup.find_all("script"):

    script_type = script.get("type", "")

    if "json" in script_type.lower():

        print(
            "JSON script:",
            script.get("id", "No ID"),
            "| Type:",
            script_type
        )

print("\n--- REPORT TEXT PREVIEW ---")

for tag in soup(["script", "style"]):
    tag.decompose()

text = soup.get_text("\n", strip=True)

print(text[:6000])

output = (
    Path(__file__).resolve().parents[1]
    / "output"
    / "anyrun_report_extracted_text.txt"
)

output.write_text(text, encoding="utf-8")

print("\n--- EXTRACTION COMPLETE ---")
print(f"Extracted characters: {len(text)}")
print(f"Output: {output}")
