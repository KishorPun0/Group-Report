import subprocess
import json
import statistics
import tempfile
import csv
from pathlib import Path

work = Path(tempfile.mkdtemp(prefix="performance_", dir="."))
program = Path("hashguard.py").resolve()
rows = []

for count in [10, 100, 1000]:

    folder = work / f"files_{count}"
    folder.mkdir()

    for i in range(count):
        (folder / f"file_{i}.txt").write_bytes(b"A" * 1024)

    baseline = work / f"baseline_{count}.json"
    log = work / f"log_{count}.txt"

    options = [
        str(folder),
        "--baseline", str(baseline),
        "--log", str(log)
    ]

    subprocess.run(
        ["python3", str(program), "init"] + options,
        check=True, capture_output=True, text=True
    )

    times = []

    print(f"\nTesting {count} files:")

    for trial in range(1, 6):

        result = subprocess.run(
            ["python3", str(program), "scan"] + options,
            check=True, capture_output=True, text=True
        )

        for line in result.stdout.splitlines():
            record = json.loads(line)

            if record["event"] == "SCAN_SUMMARY":
                seconds = record["scan_seconds"]
                times.append(seconds)
                print(f"Trial {trial}: {seconds:.6f} seconds")

    median = statistics.median(times)

    print(f"Median: {median:.6f} seconds")
    print(f"Minimum: {min(times):.6f} seconds")
    print(f"Maximum: {max(times):.6f} seconds")

    rows.append([
        count, 1024, *times, median, min(times), max(times)
    ])

with (work / "performance_results.csv").open("w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow([
        "Files", "Bytes per file", "Trial 1", "Trial 2",
        "Trial 3", "Trial 4", "Trial 5",
        "Median", "Minimum", "Maximum"
    ])
    writer.writerows(rows)

print(f"\nResults saved in {work}/performance_results.csv")
