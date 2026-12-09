#!/usr/bin/env python3
"""Create a read-only inventory of a VM directory shared with this machine."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


def inventory(root: Path, max_depth: int | None) -> list[dict[str, object]]:
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")

    records: list[dict[str, object]] = []
    for current, dirs, files in os.walk(root, followlinks=False):
        base = Path(current)
        depth = len(base.relative_to(root).parts)
        dirs[:] = sorted(d for d in dirs if not (base / d).is_symlink())
        for name in sorted(files):
            path = base / name
            try:
                info = path.lstat()
                rel = path.relative_to(root).as_posix()
                records.append({
                    "path": rel,
                    "type": "symlink" if path.is_symlink() else "file",
                    "size_bytes": info.st_size,
                    "modified_utc": datetime.fromtimestamp(
                        info.st_mtime, timezone.utc
                    ).isoformat(),
                })
            except OSError as exc:
                records.append({"path": path.relative_to(root).as_posix(), "error": str(exc)})
        if max_depth is not None and depth >= max_depth:
            dirs.clear()
    return records


def main() -> int:
    parser = argparse.ArgumentParser(
        description="List file metadata in a mounted/shared VM directory (read-only)."
    )
    parser.add_argument("directory", type=Path, help="local path to the VM shared folder")
    parser.add_argument("--max-depth", type=int, help="limit subdirectory depth; 0 means top level")
    parser.add_argument("--output", "-o", type=Path, help="write JSON to this file (default: stdout)")
    args = parser.parse_args()
    if args.max_depth is not None and args.max_depth < 0:
        parser.error("--max-depth must be zero or greater")
    try:
        rows = inventory(args.directory, args.max_depth)
        document = {"root": str(args.directory.resolve()), "read_only": True, "files": rows}
        rendered = json.dumps(document, indent=2) + "\n"
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
