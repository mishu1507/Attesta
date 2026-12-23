"""Read a small local secret through a checked descriptor."""
import os
import stat
from pathlib import Path


def read_private(path: Path) -> bytes:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("Expected a regular private file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not os.path.samestat(before, info) or info.st_nlink != 1:
            raise ValueError("Private file changed or has multiple links")
        if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise ValueError("Private file must belong to the service account with mode 0600 or 0400")
        data = stream.read(8193)
        if len(data) > 8192 or not data.strip():
            raise ValueError("Empty or oversized private file")
        return data
