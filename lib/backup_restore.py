"""Validate a complete configuration snapshot before applying a rollback."""

import os
import re
import stat
import sys
from contextlib import ExitStack

from py_compat import rmtree_at
from safe_paths import absolute_parts, directory, regular, replace_file, trusted


def read_records(snapshot, root_parts):
    records = []
    targets = set()
    with os.fdopen(regular("manifest.tsv", snapshot), encoding="utf-8") as manifest:
        trusted(os.fstat(manifest.fileno()))
        for line in manifest:
            fields = line.rstrip("\n").split("\t")
            if not line.strip():
                continue
            state, target, payload = fields[:3]
            parts = absolute_parts(target)
            if (len(parts) < 2 or parts[0] in {"proc", "sys", "dev"} or parts in targets
                    or parts[:len(root_parts)] == root_parts or root_parts[:len(parts)] == parts):
                raise ValueError(f"invalid snapshot target: {target!r}")
            targets.add(parts)
            if state == "EXISTS" and len(fields) in (3, 6):
                if not payload or payload in (".", "..") or "/" in payload or any(
                    ord(char) < 32 or ord(char) == 127 for char in payload
                ):
                    raise ValueError(f"invalid snapshot payload: {payload!r}")
                meta = fields[3:]
                if meta and meta != ["-", "-", "-"] and not (
                    re.fullmatch(r"[0-7]{1,4}", meta[0])
                    and all(re.fullmatch(r"[0-9]{1,10}", value) and int(value) < 2**32 - 1 for value in meta[1:])
                ):
                    raise ValueError(f"invalid snapshot metadata: {target!r}")
            elif state != "CREATED" or fields[2:] != ["-"]:
                raise ValueError(f"invalid snapshot record: {target!r}")

            try:
                with directory(parts[:-1]) as parent:
                    info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                    if state == "EXISTS" and not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
                        raise ValueError(f"unexpected rollback destination type: {target!r}")
            except FileNotFoundError:
                pass
            records.append((parts, fields))
    return records


def restore(root, snapshot, *, keep_firewalld_zones=False):
    root_parts = absolute_parts(root.rstrip("/"))
    if not snapshot.startswith("/"):
        snapshot = os.getcwd() + "/" + snapshot.removeprefix("./")
    snap_parts = absolute_parts(snapshot.rstrip("/"))
    if (snap_parts[:len(root_parts)] != root_parts or len(snap_parts) <= len(root_parts)
            or snap_parts[len(root_parts)] == "archives"):
        raise ValueError("snapshot must be inside the managed backup root")
    with ExitStack() as stack:
        base = stack.enter_context(directory(root_parts))
        trusted(os.fstat(base))
        snap = stack.enter_context(directory(snap_parts[len(root_parts):], parent=base, check=trusted))
        records = read_records(snap, root_parts)
        if keep_firewalld_zones:
            records = [(parts, fields) for parts, fields in records
                       if parts[:3] != ("etc", "firewalld", "zones")]
        payloads = None
        for _, fields in records:
            if fields[0] == "EXISTS":
                if payloads is None:
                    payloads = stack.enter_context(directory(("files",), parent=snap, check=trusted))
                fd = regular(fields[2], payloads)
                try:
                    trusted(os.fstat(fd))
                finally:
                    os.close(fd)
        for parts, fields in records:
            state, target, payload = fields[:3]
            try:
                with directory(parts[:-1], create=state == "EXISTS") as parent:
                    if state == "CREATED":
                        try:
                            os.unlink(parts[-1], dir_fd=parent)
                        except IsADirectoryError:
                            rmtree_at(parent, parts[-1])
                        print(f"已移除新增文件: {target}")
                        continue
                    with os.fdopen(regular(payload, payloads), "rb") as source:
                        info = os.fstat(source.fileno())
                        trusted(info)
                        mode, uid, gid = stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid
                        if len(fields) == 6 and fields[3] != "-":
                            mode, uid, gid = int(fields[3], 8), int(fields[4]), int(fields[5])
                        replace_file(parent, parts[-1], source, mode, (uid, gid), mtime_ns=info.st_mtime_ns)
                    print(f"已恢复原文件: {target}")
            except FileNotFoundError:
                if state != "CREATED":
                    raise


if __name__ == "__main__":
    try:
        root, snapshot, *options = sys.argv[1:]
        if options not in ([], ["--keep-firewalld-zones"]):
            raise ValueError("invalid snapshot restore option")
        restore(root, snapshot, keep_firewalld_zones=bool(options))
    except (OSError, ValueError) as error:
        sys.exit(f"快照校验或恢复失败: {error}")
