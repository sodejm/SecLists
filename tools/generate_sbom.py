"""Generate or check the repository's CycloneDX inventory."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys


BOM_PATH = "sbom.cdx.json"
INVENTORY_FILES = {
    BOM_PATH,
    ".github/workflows/sbom.yml",
    "tests/test_generate_sbom.py",
    "tools/generate_sbom.py",
}
DEPENDENCY_MANIFESTS = {
    "cargo.lock", "cargo.toml", "composer.json", "composer.lock", "gemfile",
    "gemfile.lock", "go.mod", "go.sum", "package.json", "package-lock.json",
    "pipfile", "pipfile.lock", "pnpm-lock.yaml", "poetry.lock", "pom.xml",
    "pyproject.toml", "setup.cfg", "setup.py", "uv.lock", "yarn.lock",
}
BINARY_EXTENSIONS = {".dll", ".dylib", ".exe", ".jar", ".msi", ".so", ".war", ".zip"}
ROOT_REF = "seclists"


def git(*args, cwd=None):
    return subprocess.check_output(["git", *args], cwd=cwd)


def inventory(root):
    entries = []
    for record in git("ls-files", "--stage", "-z", cwd=root).split(b"\0"):
        if not record:
            continue
        metadata, raw_path = record.split(b"\t", maxsplit=1)
        mode, _, stage = metadata.decode("ascii").split()
        path = raw_path.decode("utf-8")
        if stage != "0" or mode not in {"100644", "100755"}:
            raise ValueError(f"Unsupported Git index entry for {path!r} (mode {mode}, stage {stage})")
        source = root / path
        if path in INVENTORY_FILES:
            continue
        if source.resolve(strict=True) != source or not source.is_file():
            raise ValueError(f"Expected a regular file at {path!r}")
        name = source.name.lower()
        if name in DEPENDENCY_MANIFESTS or (name.startswith("requirements") and name.endswith(".txt")):
            raise ValueError(f"Review and model the newly tracked dependency manifest {path!r}")
        with source.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        entries.append((path, mode, digest))
    return sorted(entries)


def listed_sources(entries):
    paths = [PurePosixPath(path) for path, _, _ in entries]
    components = []
    if any(path.name.startswith("FUZZDB_") for path in paths):
        components.append({
            "type": "data",
            "bom-ref": "source:fuzzdb",
            "name": "FuzzDB",
            "description": "Files identified by their FUZZDB_ prefixes and credited in the repository README.",
        })
    if any("laudanum-0.8" in path.parts for path in paths):
        components.append({
            "type": "application",
            "bom-ref": "source:laudanum",
            "name": "Laudanum",
            "description": "Vendored collection. Its directory and accompanying README give different versions.",
        })
    if any(path.parts[:2] == ("Discovery", "SVNDigger") for path in paths):
        components.append({
            "type": "data",
            "bom-ref": "source:svndigger",
            "name": "SVNDigger",
            "description": "Vendored wordlists identified by the repository's credits and their directory.",
        })
    for path, _, digest in entries:
        if PurePosixPath(path).suffix.lower() in BINARY_EXTENSIONS:
            components.append({
                "type": "file",
                "bom-ref": f"file:{path}",
                "name": path,
                "hashes": [{"alg": "SHA-256", "content": digest}],
            })
    return components


def generate(entries):
    serialized = json.dumps(entries, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {"type": "data", "bom-ref": ROOT_REF, "name": "SecLists"},
            "properties": [
                {"name": "seclists:tracked-file-count", "value": str(len(entries))},
                {"name": "seclists:tracked-tree-sha256", "value": hashlib.sha256(serialized).hexdigest()},
            ],
        },
        "components": listed_sources(entries),
        "compositions": [{"aggregate": "incomplete", "assemblies": [ROOT_REF]}],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare with the committed inventory")
    args = parser.parse_args()
    try:
        root = Path(git("rev-parse", "--show-toplevel").decode().rstrip("\n")).resolve()
        bom = root / BOM_PATH
        if bom.is_symlink():
            raise ValueError(f"{BOM_PATH} must be a regular file")
        generated = (json.dumps(generate(inventory(root)), indent=2) + "\n").encode("utf-8")
        if args.check:
            if not bom.is_file() or bom.read_bytes() != generated:
                raise ValueError(f"{BOM_PATH} is missing or stale. Run python3 tools/generate_sbom.py.")
        else:
            bom.write_bytes(generated)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
