"""Generate the CycloneDX inventory from the Git index."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
BOM_PATH = ROOT / "sbom.cdx.json"
GUIDE_FILES = {"README.md", "LICENSE.md"}
TOOLING_FILES = {
    ".github/workflows/sbom.yml",
    "sbom.cdx.json",
    "scripts/sbom.py",
    "scripts/test_sbom.py",
}


def git(*args):
    return subprocess.run(
        ["git", *args], cwd=ROOT, check=True, stdout=subprocess.PIPE
    ).stdout


def document_components():
    components = {}
    entries = git("ls-files", "--stage", "-z").split(b"\0")
    for entry in filter(None, entries):
        metadata, raw_path = entry.split(b"\t", 1)
        mode, oid, stage = metadata.decode("ascii").split()
        path = raw_path.decode("utf-8")
        if stage != "0" or mode not in {"100644", "100755"}:
            raise ValueError(f"expected a regular, resolved Git index entry for {path!r}")
        if path in TOOLING_FILES:
            continue
        if not path.endswith(".md"):
            raise ValueError(f"unclassified tracked file {path!r}; review SBOM coverage")
        digest = hashlib.sha256(git("cat-file", "blob", oid)).hexdigest()
        components[path] = {
            "type": "file",
            "bom-ref": f"file:{path}",
            "name": path,
            "hashes": [{"alg": "SHA-256", "content": digest}],
        }

    missing = GUIDE_FILES - components.keys()
    if missing:
        raise ValueError(f"required guide files missing from index: {', '.join(sorted(missing))}")
    return [components[path] for path in sorted(components)]


def generate():
    guide_ref = "guide:security-best-practices"
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "data",
                "bom-ref": guide_ref,
                "name": "Security Best Practices",
            }
        },
        "components": document_components(),
        "dependencies": [{"ref": guide_ref, "dependsOn": []}],
    }
    return (json.dumps(bom, indent=2) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the saved SBOM")
    args = parser.parse_args()

    try:
        expected = generate()
        if args.check:
            try:
                actual = BOM_PATH.read_bytes()
            except FileNotFoundError:
                actual = None
            if actual != expected:
                raise ValueError(
                    "sbom.cdx.json is missing or stale; run python3 scripts/sbom.py"
                )
        else:
            BOM_PATH.write_bytes(expected)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"SBOM: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
