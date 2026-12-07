
#!/usr/bin/env python3

import argparse
import hashlib
import json
import math
import os
import re
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


# Configuration constants
HASH_BLOCK_SIZE = 65536
DEFAULT_SCAN_INTERVAL = 5


def timestamp():
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def sha256_file(path):
    """Calculate a file's SHA-256 hash and check for changes during hashing."""
    digest = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

    with os.fdopen(os.open(path, flags), "rb") as file:
        before = os.fstat(file.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise OSError("Not a regular file")

        # Read the file in blocks to reduce memory usage.
        for block in iter(lambda: file.read(HASH_BLOCK_SIZE), b""):
            digest.update(block)

        after = os.fstat(file.fileno())

    current = path.lstat()

    def signature(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns
        )

    # Ensure the file has not changed during the hashing process.
    if signature(before) != signature(after) or signature(after) != signature(current):
        raise OSError("File changed during hashing; try another scan")

    return digest.hexdigest()


def scan_directory(root):
    """Recursively scan regular files and collect hashes and scan errors."""
    hashes, seen, errors = {}, set(), []
    complete = True

    def walk_error(error):
        nonlocal complete
        complete = False
        errors.append((str(error.filename or root), str(error)))

    if not root.is_dir() or root.is_symlink():
        walk_error(OSError(f"Monitoring directory is unavailable: {root}"))
        return hashes, seen, errors, complete

    for directory, folders, files in os.walk(root, onerror=walk_error, followlinks=False):
        folders.sort()

        for name in sorted(files):
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()

            try:
                mode = path.lstat().st_mode

                # Only monitor regular files.
                if not stat.S_ISREG(mode):
                    continue

                seen.add(relative)
                hashes[relative] = sha256_file(path)

            except OSError as error:
                seen.add(relative)
                errors.append((relative, str(error)))

    return hashes, seen, errors, complete


def save_baseline(path, root, hashes):
    """Store the original file hashes in a JSON baseline."""
    data = {
        "version": 1,
        "algorithm": "SHA-256",
        "directory": str(root),
        "created_at": timestamp(),
        "files": hashes
    }

    # Prevent accidental baseline overwrites and restrict file permissions.
    with os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(data, file, indent=2, sort_keys=True)
        file.write("\n")


def load_baseline(path, root):
    """Load and validate an existing baseline file."""
    with path.open(encoding="utf-8") as file:
        data = json.load(file)

    if (not isinstance(data, dict) or data.get("version") != 1
            or data.get("algorithm") != "SHA-256" or data.get("directory") != str(root)
            or not isinstance(data.get("files"), dict)):
        raise ValueError("Invalid baseline or baseline belongs to another directory")

    for name, digest in data["files"].items():
        p = Path(name)

        if (not name or p.is_absolute() or ".." in p.parts or p.as_posix() != name
                or not p.parts or not isinstance(digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("Invalid path or SHA-256 digest in baseline")

    return data["files"]


def report(log, event, path=None, **details):
    """Record an integrity event in the log and display it in the terminal."""
    record = {"time": timestamp(), "event": event}

    if path is not None:
        record["path"] = path

    record.update(details)
    log_entry = json.dumps(record, ensure_ascii=True)

    with log.open("a", encoding="utf-8") as file:
        file.write(log_entry + "\n")

    print(log_entry, flush=True)


def initialize(root, baseline, log):
    """Perform the initial scan and create a trusted baseline."""
    if baseline.exists():
        raise FileExistsError(
            f"Baseline already exists: {baseline}. It will not be overwritten."
        )

    started = time.perf_counter()
    hashes, _, errors, complete = scan_directory(root)

    if errors or not complete:
        for path, message in errors:
            report(log, "ERROR", path, message=message)

        raise ValueError("Initial scan incomplete; no baseline was created")

    save_baseline(baseline, root, hashes)

    report(
        log,
        "BASELINE_CREATED",
        files=len(hashes),
        baseline=str(baseline),
        scan_seconds=round(time.perf_counter() - started, 6)
    )


def verify(root, baseline_hashes, log):
    """Compare current file hashes against the baseline and report changes."""
    started = time.perf_counter()
    current, seen, errors, complete = scan_directory(root)
    scan_seconds = time.perf_counter() - started

    created = sorted(current.keys() - baseline_hashes.keys())

    modified = sorted(
        name for name in current.keys() & baseline_hashes.keys()
        if current[name] != baseline_hashes[name]
    )

    # Suppress deletion alerts during incomplete scans to avoid false positives.
    deleted = sorted(baseline_hashes.keys() - seen) if complete else []

    unchanged = sum(
        current[name] == baseline_hashes[name]
        for name in current.keys() & baseline_hashes.keys()
    )

    for name in created:
        report(log, "CREATED", name, current_hash=current[name])

    for name in modified:
        report(
            log,
            "MODIFIED",
            name,
            original_hash=baseline_hashes[name],
            current_hash=current[name]
        )

    for name in deleted:
        report(log, "DELETED", name, original_hash=baseline_hashes[name])

    for name, message in errors:
        report(log, "ERROR", name, message=message)

    if not complete:
        report(log, "INCOMPLETE_SCAN", message="Deletion detection suppressed")

    if not (created or modified or deleted or errors) and complete:
        report(log, "NO_CHANGES", message="All monitored files match the baseline")

    # Provide a summary of the integrity scan results.
    report(
        log,
        "SCAN_SUMMARY",
        files_hashed=len(current),
        created=len(created),
        modified=len(modified),
        deleted=len(deleted),
        unchanged=unchanged,
        errors=len(errors),
        complete=complete and not errors,
        scan_seconds=round(scan_seconds, 6),
        total_seconds=round(time.perf_counter() - started, 6)
    )

    return not errors and complete


def main():
    """Handle command-line arguments and execute the selected operation."""
    parser = argparse.ArgumentParser(
        description="HashGuard: SHA-256 file integrity monitor"
    )

    parser.add_argument(
        "mode",
        choices=["init", "scan", "monitor"],
        help="Operation to perform"
    )

    parser.add_argument(
        "directory",
        type=Path,
        help="Dedicated directory to monitor"
    )

    parser.add_argument(
        "--baseline",
        type=Path,
        default=Path("baseline.json"),
        help="Path to the JSON file containing the trusted file hashes"
    )

    parser.add_argument(
        "--log",
        type=Path,
        default=Path("integrity.log"),
        help="Path to the log file used to record integrity events"
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_SCAN_INTERVAL,
        help=f"Seconds to wait after each scan (default: {DEFAULT_SCAN_INTERVAL})"
    )

    args = parser.parse_args()

    try:
        root = args.directory.resolve(strict=True)
        baseline, log = args.baseline.resolve(), args.log.resolve()

        if not root.is_dir() or args.directory.is_symlink():
            raise ValueError("Select a real directory, not a symbolic link")

        if baseline == log:
            raise ValueError("Baseline and log must use different files")

        if root in baseline.parents or root in log.parents or root in (baseline, log):
            raise ValueError(
                "Keep baseline.json and integrity.log outside the monitored directory"
            )

        if not math.isfinite(args.interval) or args.interval <= 0:
            raise ValueError("Interval must be a positive finite number")

        if args.mode == "init":
            initialize(root, baseline, log)

        else:
            baseline_hashes = load_baseline(baseline, root)

            if args.mode == "scan":
                return 0 if verify(root, baseline_hashes, log) else 1

            print(
                f"Monitoring {root}; {args.interval:g}s delay after each scan. "
                "Press Ctrl+C to stop.",
                flush=True
            )

            while True:
                verify(root, baseline_hashes, log)
                time.sleep(args.interval)

    except KeyboardInterrupt:
        print("\nHashGuard stopped.")

    except (OSError, ValueError) as error:
        print(f"HashGuard error: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())



if __name__ == "__main__":
    sys.exit(main())
