from pathlib import Path
import hashlib

memory_dir = Path(
    "../sandbox_reports/custom_executable/"
    "triage_windows10/memory"
)

marker = "FG_NEBULA_MEMORY_MARKER_2026_"

print("=" * 60)
print("ForensicGap - Memory Evidence Examination")
print("=" * 60)

for dump in sorted(memory_dir.glob("*.dmp")):
    data = dump.read_bytes()

    print(f"\nFile: {dump.name}")
    print(f"Size: {len(data)} bytes")
    print(f"SHA256: {hashlib.sha256(data).hexdigest()}")

    found = False

    for encoding in ["ascii", "utf-16-le"]:
        pattern = marker.encode(encoding)
        offset = data.find(pattern)

        if offset != -1:
            found = True
            print(f"Marker found: YES")
            print(f"Encoding: {encoding}")
            print(f"File offset: {hex(offset)}")

    if not found:
        print("Marker found: NO")

    print("-" * 60)