"""Record the exact source and corpus of a successful protocol test lane."""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "protocol/vectors/state-v1.json"
LOCKS = {
    "python": ("prototype/poa/uv.lock", "prototype/relay/uv.lock"),
    "openmls": ("prototype/openmls/Cargo.lock",),
}


def output(*command):
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def checked_bytes(path, source):
    name = path.relative_to(ROOT).as_posix()
    data = path.read_bytes()
    if data != subprocess.check_output(["git", "cat-file", "blob", f"{source}:{name}"], cwd=ROOT):
        raise ValueError(f"protocol input differs from the committed bytes: {name}")
    return data


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field in protocol corpus")
    return fields


def lane_cases(corpus, lane):
    """Check the entire case inventory before filtering by test lane."""
    if not isinstance(corpus, dict) or not isinstance(corpus.get("cases"), list):
        raise TypeError("expected a protocol case list")
    seen = set()
    selected = []
    for case in corpus["cases"]:
        if not isinstance(case, dict):
            raise TypeError("expected a protocol case object")
        identifier, owner = case.get("id"), case.get("owner")
        if not isinstance(identifier, str) or not identifier or identifier != identifier.strip():
            raise ValueError("invalid protocol case ID")
        if identifier in seen:
            raise ValueError("duplicate protocol case ID")
        seen.add(identifier)
        if owner not in (*LOCKS, "shared"):
            raise ValueError("unknown protocol case owner")
        if owner in (lane, "shared"):
            selected.append({"id": identifier, "owner": owner, "status": "passed"})
    if not selected:
        raise ValueError("no protocol cases for the requested lane")
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lane", choices=LOCKS, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = output("git", "rev-parse", "HEAD")
    if args.source_sha != source:
        parser.error("--source-sha must be the checked-out Git revision")
    if output("git", "status", "--porcelain"):
        parser.error("protocol receipts require a clean checkout")

    python_version = sys.version.split()[0]
    pinned_python = (ROOT / ".python-version").read_text(encoding="utf-8").strip()
    if python_version != pinned_python and not python_version.startswith(f"{pinned_python}."):
        parser.error(f"Python {python_version} does not match .python-version ({pinned_python})")

    try:
        raw = checked_bytes(CORPUS, source)
        corpus = json.loads(raw, object_pairs_hook=unique_fields)
        cases = lane_cases(corpus, args.lane)
        locks = {path: sha256(checked_bytes(ROOT / path, source)) for path in LOCKS[args.lane]}
    except (OSError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    versions = {"python": python_version}
    if args.lane == "python":
        versions["uv"] = output("uv", "--version")
    else:
        versions.update(
            rustc=output("rustc", "--version"),
            cargo=output("cargo", "--version"),
        )
    receipt = {
        "schema_version": 1,
        "source_sha": source,
        "corpus_baseline_source_sha": corpus["baseline_source_revision"],
        "corpus_version": corpus["corpus_version"],
        "corpus_sha256": sha256(raw),
        "protocol": corpus["protocol"],
        "lane": args.lane,
        "toolchain": versions,
        "locks_sha256": locks,
        "cases": cases,
    }
    args.output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"protocol corpus {receipt['corpus_sha256']} at {source} ({args.lane})")


if __name__ == "__main__":
    main()
