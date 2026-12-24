from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path


def tail_file(path: str | Path, stop_event, poll_interval: float = 0.25) -> Iterator[str]:
    """Follow a log across rename/create rotation and copy-truncate."""
    target = Path(path)
    stream = None
    inode = None
    first_open = True
    try:
        while True:
            if stop_event.is_set():
                if stream is None:
                    break
                line = stream.readline()
                if line:
                    yield line.rstrip("\n")
                    continue
                break
            try:
                stat = target.stat()
            except FileNotFoundError:
                if stream is not None:
                    line = stream.readline()
                    if line:
                        yield line.rstrip("\n")
                        continue
                    stream.close()
                    stream = None
                    inode = None
                stop_event.wait(poll_interval)
                continue
            current_inode = (stat.st_dev, stat.st_ino)
            if stream is not None and current_inode != inode:
                line = stream.readline()
                if line:
                    yield line.rstrip("\n")
                    continue
                stream.close()
                stream = None
                inode = None
            if stream is None:
                stream = target.open("r", encoding="utf-8", errors="replace")
                if first_open:
                    stream.seek(0, os.SEEK_END)
                    first_open = False
                inode = current_inode
            elif stat.st_size < stream.tell():
                stream.seek(0)
            line = stream.readline()
            if line:
                yield line.rstrip("\n")
            else:
                stop_event.wait(poll_interval)
    finally:
        if stream is not None:
            stream.close()
