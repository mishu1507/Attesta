"""Reject runtime data and private signing material without logging file contents."""
import re
import subprocess
import sys
from pathlib import PurePosixPath

PRIVATE = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")


def unsafe(name, data):
    path = PurePosixPath(name.lower())
    return (path.name.startswith(".env") and path.name != ".env.example"
            or path.name.endswith((".key", ".pem", ".db", ".sqlite", ".sqlite3", ".pfx", ".p12",
                                   "-wal", "-shm", "-journal", ".zip", ".dump", ".bak", ".kdbx"))
            or ".attesta-quarantine" in path.parts or path.name == "content.bin"
            or data.startswith((b"SQLite format 3\x00", b"PK\x03\x04")) or bool(PRIVATE.search(data)))


def main():
    files = subprocess.check_output(["git", "ls-files", "-s", "-z"]).split(b"\x00")
    bad = []
    for entry in files:
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, oid, stage = meta.split()
        if stage != b"0" or mode == b"160000":
            raise SystemExit("Unmerged file or submodule requires manual review")
        data = subprocess.check_output(["git", "cat-file", "blob", oid.decode()])
        if unsafe(name.decode("utf8", "replace"), data):
            bad.append(name.decode("utf8", "replace"))
    if bad:
        for path in bad:
            print(f"Blocked sensitive or generated file: {path!r}", file=sys.stderr)
        raise SystemExit(1)
    print("Index checked for private keys and runtime data")


if __name__ == "__main__":
    main()
