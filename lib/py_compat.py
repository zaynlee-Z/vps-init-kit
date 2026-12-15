"""Standard library helpers shared by Python 3.10+ installations."""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
import hashlib
import os


def parse_iso_utc(text):
    return datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)


def async_timeout(seconds):
    native = getattr(asyncio, "timeout", None)
    return native(seconds) if native is not None else _task_timeout(seconds)


@asynccontextmanager
async def _task_timeout(seconds):
    task = asyncio.current_task()
    if task is None:
        raise RuntimeError("timeout requires a running task")
    if seconds is None:
        yield
        return

    # A child task can lose the cancellation message on Python 3.10.
    # Track whether this timer fired as well as tagging our own cancellation.
    token = object()
    expired = False

    def expire():
        nonlocal expired
        expired = task.cancel(token)

    loop = asyncio.get_running_loop()
    timer = loop.call_soon(expire) if seconds <= 0 else loop.call_later(seconds, expire)
    try:
        yield
    except asyncio.CancelledError as error:
        if not expired or (error.args and error.args[0] is not token):
            raise
        if hasattr(task, "uncancel"):
            task.uncancel()
        raise TimeoutError from error
    finally:
        timer.cancel()


def file_sha256(path_or_stream):
    """Read from the current position and leave caller-owned streams open."""
    if not hasattr(path_or_stream, "read"):
        with open(path_or_stream, "rb") as stream:
            return file_sha256(stream)
    digest = hashlib.sha256()
    while chunk := path_or_stream.read(64 * 1024):
        digest.update(chunk)
    return digest.hexdigest()


def rmtree_at(parent_fd, name):
    """Remove one directory entry relative to an open parent without following links."""
    if name in ("", ".", "..") or "/" in name:
        raise ValueError("expected a single directory name")
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        with os.scandir(fd) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    rmtree_at(fd, entry.name)
                else:
                    os.unlink(entry.name, dir_fd=fd)
        if not os.path.samestat(os.fstat(fd), os.stat(name, dir_fd=parent_fd, follow_symlinks=False)):
            raise OSError(f"directory changed during removal: {name}")
        os.rmdir(name, dir_fd=parent_fd)
    finally:
        os.close(fd)
