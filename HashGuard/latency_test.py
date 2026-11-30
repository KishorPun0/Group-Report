import subprocess
import json
import time
import statistics
import tempfile
import csv
from pathlib import Path

work = Path(tempfile.mkdtemp(prefix="latency_", dir="."))
program = Path("hashguard.py").resolve()

folder = work / "test_files"
folder.mkdir()

for i in range(100):
    (folder / f"file_{i}.txt").write_bytes(b"A" * 1024)

target = folder / "file_0.txt"
baseline = work / "baseline.json"
log = work / "integrity.log"

options = [
    str(folder),
    "--baseline", str(baseline),
    "--log", str(log)
]

subprocess.run(
    ["python3", str(program), "init"] + options,
    check=True, capture_output=True, text=True
)

rows = []

for interval in [1, 5, 10]:

    results = []
    print(f"\nTesting {interval}-second interval:")

    for trial, phase in enumerate(
        [0.1, 0.3, 0.5, 0.7, 0.9], start=1
    ):

        target.write_bytes(b"A" * 1024)

        process = subprocess.Popen(
            ["python3", str(program), "monitor"] +
            options + ["--interval", str(interval)],
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1
        )

        def wait_for(event, path=None):
            for line in process.stdout:
                if not line.startswith("{"):
                    continue
                record = json.loads(line)
                if record["event"] == event:
                    if path is None or record.get("path") == path:
                        return
            raise RuntimeError("Monitor stopped unexpectedly")

        try:
            wait_for("SCAN_SUMMARY")

            time.sleep(interval * phase)

            target.write_bytes(b"B" * 1024)
            start = time.perf_counter()

            wait_for("MODIFIED", "file_0.txt")

            latency = time.perf_counter() - start
            results.append(latency)

            print(f"Trial {trial}: {latency:.6f} seconds")

        finally:
            process.terminate()
            process.wait()
            process.stdout.close()

    median = statistics.median(results)

    print(f"Median: {median:.6f} seconds")
    print(f"Minimum: {min(results):.6f} seconds")
    print(f"Maximum: {max(results):.6f} seconds")

    rows.append([
        interval, *results, median,
        min(results), max(results)
    ])

target.write_bytes(b"A" * 1024)

with (work / "latency_results.csv").open("w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow([
        "Interval", "Trial 1", "Trial 2", "Trial 3",
        "Trial 4", "Trial 5", "Median",
        "Minimum", "Maximum"
    ])
    writer.writerows(rows)

print(f"\nResults saved in {work}/latency_results.csv")
