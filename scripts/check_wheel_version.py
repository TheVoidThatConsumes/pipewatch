#!/usr/bin/env python3
"""Fail if a built wheel's version does not match a release tag.

Usage: check_wheel_version.py <tag> <wheel> [<wheel> ...]
"""
import sys
import zipfile
from pathlib import Path


def wheel_version(wheel: Path) -> str:
    with zipfile.ZipFile(wheel) as z:
        meta = next(n for n in z.namelist() if n.endswith(".dist-info/METADATA"))
        text = z.read(meta).decode("utf-8", errors="replace")
    for line in text.splitlines():
        if line.startswith("Version: "):
            return line.split(": ", 1)[1].strip()
    raise SystemExit(f"no Version field in {wheel}")


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    tag = argv[1].lstrip("v")
    for raw in argv[2:]:
        version = wheel_version(Path(raw))
        if version != tag:
            print(f"error: tag {tag} != wheel version {version} ({raw})", file=sys.stderr)
            return 1
    print(f"ok: wheel version(s) match tag {tag}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
