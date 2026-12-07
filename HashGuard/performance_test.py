
import subprocess
import json
import statistics
import tempfile
import csv
from pathlib import Path


# Performance testing configuration
FILE_COUNTS = [10, 100, 1000]
FILE_SIZE = 1024
NUM_TRIALS = 5

# Create a temporary workspace for performance testing.
work = Path(tempfile.mkdtemp(prefix="performance_", dir="."))
program = Path("hashguard.py").resolve()
results = []

for count in FILE_COUNTS:

    folder = work / f"files_{count}"
    folder.mkdir()

    # Generate test files of equal size for consistent benchmarking.
    for i in range(count):
        (folder / f"file_{i}.txt").write_bytes(b"A" * FILE_SIZE)

    baseline = work / f"baseline_{count}.json"
    log = work / f"log_{count}.txt"

    options = [
        str(folder),
        "--baseline", str(baseline),
        "--log", str(log)
    ]

    # Initialize the baseline before conducting performance tests.
    subprocess.run(
        ["python3", str(program), "init"] + options,
        check=True,
        capture_output=True,
        text=True
    )

    scan_times = []

    print(f"\nTesting {count} files:")

    # Conduct multiple trials to improve measurement reliability.
    for trial in range(1, NUM_TRIALS + 1):

        result = subprocess.run(
            ["python3", str(program), "scan"] + options,
            check=True,
            capture_output=True,
            text=True
        )

        # Extract scan duration from the JSON scan summary.
        for line in result.stdout.splitlines():
            record = json.loads(line)

            if record["event"] == "SCAN_SUMMARY":
                seconds = record["scan_seconds"]
                scan_times.append(seconds)
                print(f"Trial {trial}: {seconds:.6f} seconds")

    # Calculate performance statistics.
    median_time = statistics.median(scan_times)
    minimum_time = min(scan_times)
    maximum_time = max(scan_times)

    print(f"Median: {median_time:.6f} seconds")
    print(f"Minimum: {minimum_time:.6f} seconds")
    print(f"Maximum: {maximum_time:.6f} seconds")

    results.append([
        count,
        FILE_SIZE,
        *scan_times,
        median_time,
        minimum_time,
        maximum_time
    ])

# Export performance measurements to a CSV file for further analysis.
results_path = work / "performance_results.csv"

with results_path.open("w", newline="", encoding="utf-8") as file:
    writer = csv.writer(file)

    writer.writerow([
        "Files",
        "Bytes per file",
        *[f"Trial {i}" for i in range(1, NUM_TRIALS + 1)],
        "Median",
        "Minimum",
        "Maximum"
    ])

    writer.writerows(results)

print(f"\nResults saved in {results_path}")
