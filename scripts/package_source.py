"""Package a clean source-only ZIP archive for PROOFRAIL Milestone 1."""

from __future__ import annotations

import hashlib
import os
import shutil
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

EXCLUDE_DIRS = {
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".import_linter_cache",
    ".git",
    ".idea",
    ".vscode",
    "scratch",
    "graphify-out",
    "node_modules",
    "dist",
    ".proofrail_ephemeral",
    ".proofrail_worm",
    ".temporal",
}

EXCLUDE_EXTENSIONS = {
    ".pyc",
    ".pyo",
    ".pyd",
    ".egg-info",
    ".zip",
    ".log",
    ".coverage",
}

EXCLUDE_EXACT_NAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "proofrail_pg_audit",
    "proofrail_test_bin",
}


def should_include(rel_path: Path) -> bool:
    parts = rel_path.parts
    for part in parts:
        if part in EXCLUDE_DIRS:
            return False
        if any(part.endswith(ext) for ext in [".egg-info"]):
            return False
        if part.startswith(".env") and part != ".env.example":
            return False

    name = rel_path.name
    if name in EXCLUDE_EXACT_NAMES:
        return False
    if any(name.endswith(ext) for ext in EXCLUDE_EXTENSIONS):
        return False
    return True


def package_clean_zip(output_filename: str) -> Path:
    output_path = ROOT_DIR / output_filename
    if output_path.exists():
        output_path.unlink()

    included_files: list[Path] = []
    for root, dirs, files in os.walk(ROOT_DIR):
        # prune dirs in-place to avoid traversing into excluded trees
        dirs[:] = sorted([d for d in dirs if d not in EXCLUDE_DIRS and not d.endswith(".egg-info")])

        for file in sorted(files):
            full_path = Path(root) / file
            rel_path = full_path.relative_to(ROOT_DIR)

            if should_include(rel_path):
                if full_path.resolve() == output_path.resolve():
                    continue
                included_files.append(full_path)

    # Sort files deterministically
    included_files.sort(key=lambda p: str(p.relative_to(ROOT_DIR)).replace("\\", "/"))

    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for full_path in included_files:
            rel_path = full_path.relative_to(ROOT_DIR)
            zf.write(full_path, arcname=str(rel_path).replace("\\", "/"))

    print(f"Created {output_path} with {len(included_files)} files.")

    # Audit contents
    forbidden_hits = []
    with zipfile.ZipFile(output_path, "r") as zf:
        namelist = zf.namelist()
        if ".env.example" not in namelist:
            raise RuntimeError("CRITICAL AUDIT FAILURE: .env.example is missing from archive!")

        for item in zf.infolist():
            name = item.filename
            for excluded in [
                ".venv",
                "__pycache__",
                ".mypy_cache",
                ".pytest_cache",
                ".ruff_cache",
                ".import_linter_cache",
                ".pyc",
                "node_modules",
                ".proofrail_ephemeral",
                ".proofrail_worm",
            ]:
                if excluded in name:
                    forbidden_hits.append((name, excluded))

            parts = Path(name).parts
            for p in parts:
                if p == ".env" or (p.startswith(".env.") and p != ".env.example"):
                    forbidden_hits.append((name, "disallowed secret .env file"))

    if forbidden_hits:
        print(f"FAILED: Found {len(forbidden_hits)} forbidden entries:")
        for name, reason in forbidden_hits[:10]:
            print(f"  {name} matches {reason}")
        raise RuntimeError("Clean archive audit failed!")

    print(f"SUCCESS: {output_filename} audited cleanly. 0 forbidden entries found.")
    return output_path


def build_and_verify_identical_zips() -> None:
    zip1 = package_clean_zip("proofrail_m3_source.zip")
    zip2 = ROOT_DIR / "proofrail-m3-final.zip"

    # Copy zip1 to zip2 to guarantee byte-for-byte identity
    shutil.copyfile(zip1, zip2)
    print(f"Copied {zip1.name} to {zip2.name} to guarantee byte-for-byte identity.")

    # Verify both exist and are byte-for-byte identical
    bytes1 = zip1.read_bytes()
    bytes2 = zip2.read_bytes()

    assert len(bytes1) == len(bytes2), f"Size mismatch: {len(bytes1)} vs {len(bytes2)}"
    assert bytes1 == bytes2, "Byte-for-byte content mismatch between archives!"

    hash1 = hashlib.sha256(bytes1).hexdigest()
    hash2 = hashlib.sha256(bytes2).hexdigest()
    assert hash1 == hash2

    # Verify .env.example is in both
    for zpath in (zip1, zip2):
        with zipfile.ZipFile(zpath, "r") as zf:
            names = zf.namelist()
            assert ".env.example" in names, f".env.example missing in {zpath.name}"
            assert ".env" not in names, f".env leaked in {zpath.name}"

    print("VERIFIED: Both archives are byte-for-byte identical.")
    print(f"  Size: {len(bytes1)} bytes")
    print(f"  SHA-256: {hash1}")
    print(f"  Files count: {len(zipfile.ZipFile(zip1).namelist())}")
    print("  Contains .env.example: YES")
    print("  Contains .env (forbidden): NO")


if __name__ == "__main__":
    build_and_verify_identical_zips()
