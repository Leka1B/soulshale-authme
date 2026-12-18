#!/usr/bin/env python3
"""Build the AuthMeReloaded .soul plugin package for Soulshale.

The package contains plugin.toml, LICENSE, NOTICE and native/<triple>/<library>
for the five release targets. Entries are written in a fixed order with fixed
timestamps so the archive bytes only depend on its inputs.
"""

from __future__ import annotations

import argparse
import hashlib
import platform
import re
import sys
import zipfile
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    tomllib = None

REPO_ROOT = Path(__file__).resolve().parent.parent

TARGETS: dict[str, str] = {
    "x86_64-unknown-linux-gnu": "libsoulshale_authmereloaded.so",
    "aarch64-unknown-linux-gnu": "libsoulshale_authmereloaded.so",
    "x86_64-pc-windows-msvc": "soulshale_authmereloaded.dll",
    "x86_64-apple-darwin": "libsoulshale_authmereloaded.dylib",
    "aarch64-apple-darwin": "libsoulshale_authmereloaded.dylib",
}

ROOT_FILES = ("plugin.toml", "LICENSE", "NOTICE")
ZIP_DATE = (1980, 1, 1, 0, 0, 0)


def read_plugin_version(plugin_toml: Path) -> str:
    raw = plugin_toml.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(raw)
        version = data.get("version")
    else:
        match = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', raw)
        version = match.group(1) if match else None
    if not isinstance(version, str) or not version:
        raise SystemExit(f"plugin.toml has no version: {plugin_toml}")
    return version


def host_triple() -> str:
    system = platform.system()
    machine = platform.machine().lower()
    if system == "Windows":
        if machine not in ("amd64", "x86_64"):
            raise SystemExit(f"unsupported Windows host architecture: {machine}")
        return "x86_64-pc-windows-msvc"
    if system == "Darwin":
        return "aarch64-apple-darwin" if machine in ("arm64", "aarch64") else "x86_64-apple-darwin"
    if system == "Linux":
        return "aarch64-unknown-linux-gnu" if machine in ("aarch64", "arm64") else "x86_64-unknown-linux-gnu"
    raise SystemExit(f"unsupported host platform: {system} {machine}")


def native_candidates(target: str, library: str, native_dir: Path | None, repo: Path) -> list[Path]:
    if native_dir is not None:
        return [
            native_dir / "native" / target / library,
            native_dir / target / library,
        ]
    return [repo / "target" / target / "release" / library]


def build_entries(
    repo: Path,
    native_dir: Path | None,
    selected_targets: list[str],
    allow_missing: bool,
) -> tuple[list[tuple[str, bytes]], list[str]]:
    entries: list[tuple[str, bytes]] = []
    for name in ROOT_FILES:
        path = repo / name
        if not path.is_file():
            raise SystemExit(f"required package file missing: {path}")
        entries.append((name, path.read_bytes()))

    missing: list[str] = []
    natives: list[tuple[str, bytes]] = []
    for target in sorted(selected_targets):
        library = TARGETS[target]
        candidates = native_candidates(target, library, native_dir, repo)
        found = next((p for p in candidates if p.is_file() and p.stat().st_size > 0), None)
        if found is None:
            if allow_missing:
                missing.append(target)
                continue
            looked = ", ".join(str(p) for p in candidates)
            raise SystemExit(
                f"missing native library for {target} (looked in: {looked}); "
                "build that target, pass --native-dir, or use --allow-missing-targets / --built"
            )
        natives.append((f"native/{target}/{library}", found.read_bytes()))

    if not natives:
        raise SystemExit("no native libraries found; refusing to build an empty plugin package")
    entries.extend(natives)
    return entries, missing


def write_archive(output: Path, entries: list[tuple[str, bytes]], version: str) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)

    with zipfile.ZipFile(output, "r") as archive:
        bad = archive.testzip()
        if bad is not None:
            raise SystemExit(f"archive integrity check failed at {bad}")
        names = archive.namelist()
        expected = [name for name, _ in entries]
        if names != expected:
            raise SystemExit(f"archive entry mismatch: {names} != {expected}")
        for required in ("plugin.toml", "LICENSE", "NOTICE"):
            if required not in names:
                raise SystemExit(f"archive missing required entry: {required}")
        if archive.read("plugin.toml") != next(data for name, data in entries if name == "plugin.toml"):
            raise SystemExit("archived plugin.toml differs from source")
        archived_version = read_plugin_version_bytes(archive.read("plugin.toml"))
        if archived_version != version:
            raise SystemExit(f"archived plugin.toml version {archived_version!r} != requested {version!r}")
        if not any(name.startswith("native/") for name in names):
            raise SystemExit("archive contains no native library")


def read_plugin_version_bytes(raw: bytes) -> str:
    text = raw.decode("utf-8")
    if tomllib is not None:
        return str(tomllib.loads(text).get("version", ""))
    match = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', text)
    return match.group(1) if match else ""


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="package.py",
        description="Build authme-<version>.soul from plugin.toml, LICENSE, NOTICE and native/<triple>/<library>.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="repository root holding plugin.toml (default: parent of scripts/)",
    )
    parser.add_argument(
        "--native-dir",
        type=Path,
        help="directory holding native/<triple>/<library> or <triple>/<library> "
        "(default: <repo>/target/<triple>/release/<library>)",
    )
    parser.add_argument(
        "--built",
        action="store_true",
        help="package only the current host target from target/<host-triple>/release",
    )
    parser.add_argument(
        "--allow-missing-targets",
        action="store_true",
        help="skip native targets that were not built instead of failing",
    )
    parser.add_argument(
        "--version",
        help="expected plugin version; fail if plugin.toml declares a different version",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="output directory (default: <repo>/dist)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="resolve and validate inputs without writing the archive",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    repo = args.repo_root.resolve()
    plugin_toml = repo / "plugin.toml"
    if not plugin_toml.is_file():
        raise SystemExit(f"plugin.toml not found in repo root {repo}")

    version = read_plugin_version(plugin_toml)
    if args.version is not None and args.version != version:
        raise SystemExit(f"--version {args.version!r} does not match plugin.toml version {version!r}")

    if args.built:
        selected = [host_triple()]
    else:
        selected = list(TARGETS)

    native_dir = args.native_dir.resolve() if args.native_dir else None
    entries, skipped = build_entries(repo, native_dir, selected, args.allow_missing_targets or args.built)

    output_dir = (args.output_dir.resolve() if args.output_dir else repo / "dist")
    output = output_dir / f"authme-{version}.soul"

    if args.dry_run:
        print(f"dry-run: would write {output}")
        for name, data in entries:
            print(f"  {name} ({len(data)} bytes)")
        for target in skipped:
            print(f"  skipped target: {target}")
        return 0

    write_archive(output, entries, version)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    print(f"package: {output}")
    print(f"size: {output.stat().st_size} bytes")
    print(f"sha256: {digest}")
    for name, data in entries:
        print(f"  {name} ({len(data)} bytes)")
    for target in skipped:
        print(f"  skipped target: {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
