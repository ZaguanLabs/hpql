#!/usr/bin/env python3
"""Verify a release against a separately trusted digest. Never execute its contents."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat

BINS = ("hpql", "hpqld", "hpql-mysql-bridge")
ASSETS = ("hpqld.service", "hpql-mysql-bridge.service", "hpqld.env.example",
          "gitea-access.sh", "sync-gitea-db.sh", "hpql-mariadb-sync.service",
          "hpql-mariadb-sync.timer")
FILES = sorted((*BINS, *ASSETS, "Cargo.lock", "LICENSE", "build-info.json"))
MANIFEST = "SHA256SUMS"
MAX_FILE_SIZE = 64 << 20


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    return sha.hexdigest()


def manifest(directory):
    return "".join(f"{digest(directory / name)}  {name}\n" for name in FILES).encode("ascii")


def check_files(directory):
    if directory.is_symlink() or {p.name for p in directory.iterdir()} != {*FILES, MANIFEST}:
        raise ValueError("unexpected or missing release files")
    for name in (*FILES, MANIFEST):
        meta = (directory / name).lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_size > MAX_FILE_SIZE:
            raise ValueError(f"invalid release file {name}")


def verify(directory, expected):
    check_files(directory)
    if not re.fullmatch("[a-f0-9]{64}", expected) or digest(directory / MANIFEST) != expected:
        raise ValueError("manifest differs from trusted SHA-256")
    if manifest(directory) != (directory / MANIFEST).read_bytes():
        raise ValueError("release contents differ from manifest")
    info = json.loads((directory / "build-info.json").read_bytes())
    if platform.system() != "Linux" or info["architecture"] != platform.machine():
        raise ValueError("incompatible host architecture or OS")
    libc = os.confstr("CS_GNU_LIBC_VERSION") or ""
    if not libc.startswith("glibc ") or tuple(map(int, libc.split()[1].split("."))) < tuple(info["glibc"]):
        raise ValueError("incompatible host glibc")


def stage(source, expected, dest):
    """Use a fresh private destination. Verify the copied bytes before use."""
    check_files(source)
    dest.mkdir(mode=0o700)
    try:
        for name in (*FILES, MANIFEST):
            # Reject symlinks even if the source changed after the initial check.
            fd = os.open(source / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as src, (dest / name).open("xb") as dst:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError(f"expected regular file {name}")
                while chunk := src.read(1024 * 1024):
                    if dst.tell() + len(chunk) > MAX_FILE_SIZE:
                        raise ValueError(f"oversized file {name}")
                    dst.write(chunk)
            (dest / name).chmod(0o700 if name in BINS else 0o600)
        verify(dest, expected)
    except BaseException:
        shutil.rmtree(dest)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    parser.add_argument("sha256", help="trusted SHA-256 of SHA256SUMS")
    parser.add_argument("--stage", type=Path, help="copy into a new private directory and verify there")
    args = parser.parse_args()
    try:
        if args.stage:
            stage(args.release, args.sha256, args.stage)
        else:
            verify(args.release, args.sha256)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Release rejected: {error}\n")
    print("Release verified.")


if __name__ == "__main__":
    main()
