"""Descriptor-relative file operations for privileged maintenance."""

import errno
import os
import secrets
import shutil
import stat
from contextlib import contextmanager

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def absolute_parts(path):
    if not path.startswith("/") or any(part in ("", ".", "..") for part in path[1:].split("/")):
        raise ValueError(f"invalid absolute path: {path!r}")
    if any(ord(char) < 32 or ord(char) == 127 for char in path):
        raise ValueError(f"control character in path: {path!r}")
    return tuple(path[1:].split("/"))


@contextmanager
def directory(parts, *, parent=None, create=False, check=None):
    fd = os.open("/", DIR_FLAGS) if parent is None else os.dup(parent)
    try:
        for name in parts:
            try:
                child = os.open(name, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(name, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(name, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            if check:
                check(os.fstat(fd))
        yield fd
    finally:
        os.close(fd)


def regular(name, parent, flags=os.O_RDONLY, mode=0o600):
    if flags & os.O_CREAT:
        return os.open(name, flags | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=parent)
    # O_PATH pins the entry without opening a device or blocking on a FIFO.
    entry = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    try:
        info = os.fstat(entry)
        if stat.S_ISLNK(info.st_mode):
            raise OSError(errno.ELOOP, "symbolic link refused", name)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f"expected a regular file with one link: {name!r}")
        return os.open(f"/proc/self/fd/{entry}", flags)
    finally:
        os.close(entry)


def trusted(info):
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("path must be owned by the privileged user and not writable by group or others")


@contextmanager
def private_directory(parent):
    name = ".vpskit-" + secrets.token_hex(16)
    os.mkdir(name, 0o700, dir_fd=parent)
    fd = None
    try:
        # A service that can write the parent can replace the directory entry.
        # Verify the opened directory before writing any privileged files into it.
        fd = os.open(name, DIR_FLAGS, dir_fd=parent)
        trusted(os.fstat(fd))
        yield fd
    finally:
        if fd is not None:
            try:
                entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if os.path.samestat(entry, os.fstat(fd)):
                    os.rmdir(name, dir_fd=parent)
            except FileNotFoundError:
                pass
            finally:
                os.close(fd)


def replace_file(parent, name, source, mode, owner, *, mtime_ns=None):
    with private_directory(parent) as staging:
        fd = regular("payload", staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(source, out)
                out.flush()
                if owner != (-1, -1):
                    os.fchown(out.fileno(), *owner)
                os.fchmod(out.fileno(), mode)
                if mtime_ns is not None:
                    os.utime(out.fileno(), ns=(mtime_ns, mtime_ns))
                os.fsync(out.fileno())
            os.replace("payload", name, src_dir_fd=staging, dst_dir_fd=parent)
        finally:
            try:
                os.unlink("payload", dir_fd=staging)
            except FileNotFoundError:
                pass


def apply_metadata(fd, mode, uid, gid):
    if os.geteuid() == 0:
        os.fchown(fd, uid, gid)
    os.fchmod(fd, mode)


def ensure_dir(parent, name, mode, uid, gid=None):
    with directory((name,), parent=parent, create=True) as fd:
        if os.fstat(fd).st_uid not in (os.geteuid(), uid):
            raise ValueError(f"unexpected directory owner: {name!r}")
        apply_metadata(fd, mode, uid, uid if gid is None else gid)


def set_file(parent, name, uid, gid, mode, *, create=False):
    try:
        try:
            fd = regular(name, parent)
        except FileNotFoundError:
            if not create:
                return
            fd = regular(name, parent, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            apply_metadata(fd, mode, uid, gid)
        finally:
            os.close(fd)
    except (ValueError, OSError) as error:
        # A service can legitimately use links in its own volume. Leave link
        # metadata and its referent untouched, and fail on unrelated I/O errors.
        if isinstance(error, ValueError) or error.errno == errno.ELOOP:
            return
        raise


def lock_tree(parent, path, uid, gid, *, dir_mode=None, file_mode=None):
    try:
        with directory(path, parent=parent) as base:
            info = os.fstat(base)
            apply_metadata(base, dir_mode or stat.S_IMODE(info.st_mode), uid, gid)
            for name in os.listdir(base):
                try:
                    info = os.stat(name, dir_fd=base, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISDIR(info.st_mode):
                    lock_tree(base, (name,), uid, gid, dir_mode=dir_mode, file_mode=file_mode)
                elif stat.S_ISREG(info.st_mode):
                    set_file(base, name, uid, gid, file_mode or stat.S_IMODE(info.st_mode))
    except FileNotFoundError:
        pass
    except NotADirectoryError:
        # O_DIRECTORY | O_NOFOLLOW also returns ENOTDIR for a directory symlink.
        pass
