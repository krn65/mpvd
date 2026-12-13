"""Check MPVD checksums and indexed archive members without extracting files."""

import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SIDES = {"fixed": "commit", "vulnerable": "parent"}
COLUMNS = [
    "bug_id", "service", "repository", "path", "commit", "parent",
    "fixed_file", "vulnerable_file", "fixed_sha256", "vulnerable_sha256",
]
SHA256 = re.compile(r"[0-9a-f]{64}")


def digest(stream):
    result = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        result.update(chunk)
    return result.hexdigest()


def check_download():
    expected = {"source_pairs.csv"}
    for side in SIDES:
        name = f"source_code-{side}.7z"
        expected.update([name, name + ".manifest.json"])
    for directory in ("cve_data", "cve_details_data", "cwe_data", "product_bug_ids", "product_data"):
        for path in (ROOT / directory).iterdir():
            if path.is_file() and not path.name.startswith("."):
                expected.add(path.relative_to(ROOT).as_posix())

    sums = {}
    for number, line in enumerate((ROOT / "SHA256SUMS").read_text().splitlines(), 1):
        checksum, _, name = line.partition("  ")
        if not SHA256.fullmatch(checksum) or name not in expected or name in sums:
            raise ValueError(f"SHA256SUMS:{number}: invalid, unexpected or duplicate entry {name!r}")
        with (ROOT / name).open("rb") as stream:
            if digest(stream) != checksum:
                raise ValueError(f"{name}: SHA-256 mismatch")
        sums[name] = checksum
    missing = expected - sums.keys()
    if missing:
        raise ValueError(f"Missing checksums for {sorted(missing)}")
    print(f"Verified {len(sums):,} checksums")
    return sums


def read_pairs():
    ids = set((ROOT / "product_bug_ids/all_bug_ids-unique.txt").read_text().split())
    members = {side: {} for side in SIDES}
    count = 0
    with (ROOT / "source_pairs.csv").open(encoding="utf-8", newline="") as stream:
        rows = csv.DictReader(stream, strict=True)
        if rows.fieldnames != COLUMNS:
            raise ValueError("source_pairs.csv: unexpected header")
        for row in rows:
            location = f"source_pairs.csv:{rows.line_num}"
            if None in row or not all(row.values()):
                raise ValueError(f"{location}: missing or extra field")
            bug = row["bug_id"]
            if bug not in ids or row["service"] not in ("hg", "github"):
                raise ValueError(f"{location}: unknown bug ID or service")
            path = row["path"]
            if path.startswith("/") or ".." in path.split("/") or "\\" in path:
                raise ValueError(f"{location}: invalid source path")
            filename = path.replace("/", "_").replace("-", "_")
            if row["commit"] == row["parent"]:
                raise ValueError(f"{location}: identical commit and parent")
            for side, field in SIDES.items():
                revision = row[field]
                checksum = row[f"{side}_sha256"]
                name = row[f"{side}_file"]
                if not re.fullmatch(r"[0-9a-f]{40}", revision) or not SHA256.fullmatch(checksum):
                    raise ValueError(f"{location}: invalid {field} or {side} hash")
                if name != f"source_code-{side}/{bug}-{revision}-{side}-{filename}":
                    raise ValueError(f"{location}: inconsistent {side} filename")
                if name in members[side]:
                    raise ValueError(f"{location}: duplicate member {name}")
                members[side][name] = checksum
            count += 1
    if not count:
        raise ValueError("source_pairs.csv: empty index")
    return members, count


def check_archive(tool, side, checksum, indexed):
    name = f"source_code-{side}.7z"
    manifest = json.loads((ROOT / (name + ".manifest.json")).read_text())
    if (not isinstance(manifest, dict) or manifest.get("archive_name") != name
            or manifest.get("archive_sha256") != checksum
            or manifest.get("source_directory") != f"source_code-{side}"):
        raise ValueError(f"{name}: manifest identity or checksum mismatch")

    seen = set()
    size = 0
    # bsdtar converts 7z to a tar stream. Never write archive paths to disk.
    command = [tool, "-cf", "-", "@" + name]
    # An early validation failure closes the pipe and can cause a misleading
    # write error from bsdtar. Report reader failures via its exit status.
    with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
            for entry in archive:
                if entry.isdir():
                    continue
                if not entry.isfile() or entry.name in seen:
                    raise ValueError(f"{name}: unexpected or duplicate member {entry.name}")
                seen.add(entry.name)
                size += entry.size
                if entry.name in indexed:
                    with archive.extractfile(entry) as stream:
                        if digest(stream) != indexed[entry.name]:
                            raise ValueError(f"{entry.name}: SHA-256 mismatch")
        # Drain trailing tar padding before checking the producer's exit status.
        while process.stdout.read(65536):
            pass
        if process.wait():
            raise ValueError(f"{name}: bsdtar failed (exit {process.returncode}), check 7z support")
    missing = indexed.keys() - seen
    if missing:
        raise ValueError(f"{name}: {len(missing)} missing members, including {min(missing)}")
    if len(seen) != manifest.get("file_count") or size != manifest.get("total_size"):
        raise ValueError(f"{name}: file count or total size disagrees with manifest")
    print(f"{name}: {len(seen):,} files, {size:,} bytes, {len(indexed):,} member hashes verified")


def main():
    tool = shutil.which("bsdtar")
    if not tool and sys.platform == "darwin":
        tool = shutil.which("tar")
    if not tool:
        raise ValueError("Install bsdtar with 7z support (libarchive-tools on Debian/Ubuntu)")
    sums = check_download()
    members, count = read_pairs()
    for side in SIDES:
        check_archive(tool, side, sums[f"source_code-{side}.7z"], members[side])
    print(f"Verified {count:,} source pairs")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, csv.Error, tarfile.TarError) as error:
        sys.exit(f"Validation failed: {error}")
