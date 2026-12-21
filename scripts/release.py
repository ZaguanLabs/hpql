#!/usr/bin/env python3
"""Check HPQL and smoke-test a clean release. Optionally reproduce and stage it."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

from smoke import smoke

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
from verify_release import ASSETS, BINS, MANIFEST, digest, manifest, stage, verify


def run(*args, **kwargs):
    print("+", *args, flush=True)
    subprocess.run(args, cwd=ROOT, check=True, **kwargs)


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def source_digest():
    # Fingerprint source bytes, including pending edits, without VCS metadata,
    # credentials, build directories, host paths or timestamps.
    paths = [ROOT / f for f in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml",
                                "deny.toml", "LICENSE")]
    for directory, patterns in (("crates", ("*.rs", "Cargo.toml")),
                                ("scripts", ("*.py", "*.ts")), ("deploy", ("*.py", "*.sh", "*.service",
                                                                      "*.timer", "*.example")),
                                ("sdk", ("*.ts", "*.go", "go.mod", "*.php", "*.py"))):
        for pattern in patterns:
            paths.extend((ROOT / directory).rglob(pattern))
    sha = hashlib.sha256()
    for path in sorted(paths):
        sha.update(f"{digest(path)}  {path.relative_to(ROOT)}\n".encode())
    return sha.hexdigest()


def checks():
    pinned = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    for tool in ("rustc", "cargo"):
        if output(tool, "--version").split()[1] != pinned:
            raise ValueError(f"{tool} {pinned} is required")
    for tool in ("go", "php", "bun", "mariadb", "systemd-analyze", "objdump"):
        if not shutil.which(tool):
            raise ValueError(f"missing release tool {tool}")
    for path in sorted((*ROOT.glob("scripts/*.sh"), *ROOT.glob("deploy/*.sh"))):
        run("bash", "-n", path)
    run(sys.executable, "-B", "scripts/test_release.py")
    run("cargo", "fmt", "--all", "--", "--check")
    run("cargo", "fetch", "--locked")
    run("cargo", "audit", "--deny", "warnings")
    run("cargo", "deny", "--locked", "--workspace", "--all-features", "check")
    run("cargo", "clippy", "--frozen", "--workspace", "--all-targets", "--all-features",
        "--", "-D", "warnings")
    run("cargo", "test", "--frozen", "--workspace", "--all-features")


def build(target):
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    env = dict(os.environ, CFLAGS="-std=gnu11", SOURCE_DATE_EPOCH="0", CARGO_INCREMENTAL="0")
    env.pop("RUSTFLAGS", None)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
        f"--remap-path-prefix={src}={dest}" for src, dest in
        ((ROOT, "/hpql"), (home, "/cargo"), (target, "/target")))
    run("cargo", "build", "--frozen", "--workspace", "--release", "--bins",
        "--target-dir", target, env=env)
    return target / "release"


def glibc_version(binary):
    symbols = output("objdump", "-T", binary)
    versions = re.findall(r"GLIBC_(\d+(?:\.\d+)+)", symbols)
    if not versions:
        raise ValueError(f"missing glibc version information for {binary.name}")
    return max(tuple(map(int, v.split("."))) for v in versions)


def bundle(bins, dest, fingerprint):
    dest.mkdir(mode=0o700)
    glibc = max(glibc_version(bins / name) for name in BINS)
    if glibc > (2, 34):
        raise ValueError(f"release needs glibc {glibc}, above the EL9 limit of 2.34")
    for name in BINS:
        shutil.copyfile(bins / name, dest / name)
        (dest / name).chmod(0o700)
    for name in ASSETS:
        shutil.copyfile(ROOT / "deploy" / name, dest / name)
    for name in ("Cargo.lock", "LICENSE"):
        shutil.copyfile(ROOT / name, dest / name)
    package = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]
    info = {"version": package["version"], "source_sha256": fingerprint,
            "rustc": output("rustc", "-Vv"), "cargo": output("cargo", "-V"),
            "architecture": platform.machine(), "glibc": glibc}
    (dest / "build-info.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    (dest / MANIFEST).write_bytes(manifest(dest))
    expected = digest(dest / MANIFEST)
    verify(dest, expected)
    return expected


def check_units(release, work):
    units = []
    for name in ("hpqld.service", "hpql-mysql-bridge.service"):
        unit = work / name
        unit.write_text((release / name).read_text().replace("/usr/local/bin/", f"{release}/"))
        units.append(unit)
    run("systemd-analyze", "verify", *units)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="rebuild independently and write a new directory")
    args = parser.parse_args()
    if args.output and (args.output.exists() or args.output.is_symlink()):
        parser.error("output already exists")
    for key in list(os.environ):
        if key.startswith(("HPQL_", "MYSQL_", "MARIADB_")):
            del os.environ[key]
    fingerprint = source_digest()
    checks()
    with tempfile.TemporaryDirectory(prefix="hpql-build-") as directory:
        work = Path(directory)
        release = work / "release"
        expected = bundle(build(work / "first"), release, fingerprint)
        check_units(release, work)
        smoke(release)
        if args.output:
            second = bundle(build(work / "second"), work / "repeat", fingerprint)
            if second != expected:
                raise ValueError("two clean builds produced different manifests")
        if fingerprint != source_digest():
            raise ValueError("source changed during checks")
        if args.output:
            stage(release, expected, args.output)
            print(f"Verified release in {args.output}\nSHA256SUMS digest {expected}")
        else:
            print("Release checks passed.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Release failed: {error}")
