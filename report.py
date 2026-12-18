"""
The scan report and the rows it becomes.

The JSON report (--json) is versioned by SCHEMA_VERSION: a field is never
renamed or given a new meaning without bumping it. The rows (--records) are
the report flattened for a table, one row per finding per identifier, with
the columns declared in record-schema.json.
"""

import datetime
import hashlib
import json
import os
import re
import subprocess
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

SCHEMA_VERSION = 1

RECORD_SCHEMA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "record-schema.json")

_FINDING_FIELDS = [
    "id",
    "file",
    "line",
    "column",
    "rule",
    "provider",
    "kind",
    "description",
    "importance",
    "severity",
    "pattern",
    "match",
    "match_length",
    "context",
    "identifiers",
    "ignored_by",
]


def _git(path: str, *args: str) -> Optional[str]:
    try:
        result = subprocess.run(
            ["git", "-C", path, *args], capture_output=True, text=True, timeout=10, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    value = result.stdout.strip()
    return value if result.returncode == 0 and value else None


def normalise_repository(remote: Optional[str]) -> Optional[str]:
    """
    Turn a git remote into a repository name with no credentials in it.

    A remote URL can carry a token (https://user:ghp_...@github.com/o/r), and
    this value is written into the report, so the userinfo is always
    dropped. GitHub remotes become "owner/name", the same form as
    GITHUB_REPOSITORY, so a local scan and a CI scan of one repo agree.
    """
    if not remote:
        return None
    remote = re.sub(r"^([a-z][a-z0-9+.\-]*://)[^/@]*@", r"\1", remote, flags=re.I)
    match = re.match(r"^(?:https?://|ssh://)?(?:git@)?github\.com[:/](.+?)(?:\.git)?/?$", remote)
    if match:
        return match.group(1)
    return remote


def scan_metadata(scan_path: str, ruleset: str) -> Dict[str, Any]:
    """
    Where and when the scan ran. GitHub Actions' variables are used when they
    are set; otherwise git is asked about the scanned directory.
    """
    env = os.environ
    in_actions = env.get("GITHUB_ACTIONS", "").lower() == "true"

    def number(name: str) -> Optional[int]:
        value = env.get(name, "")
        return int(value) if value.isdigit() else None

    if in_actions:
        repository = env.get("GITHUB_REPOSITORY") or None
        commit = env.get("GITHUB_SHA") or None
        ref = env.get("GITHUB_REF") or None
    else:
        repository = normalise_repository(_git(scan_path, "remote", "get-url", "origin"))
        commit = _git(scan_path, "rev-parse", "HEAD")
        ref = _git(scan_path, "symbolic-ref", "-q", "HEAD")

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "fides",
        "scanned_at": datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "ruleset": ruleset,
        "repository": repository,
        "commit": commit,
        "ref": ref,
        "workflow": (env.get("GITHUB_WORKFLOW") or None) if in_actions else None,
        "run_id": number("GITHUB_RUN_ID") if in_actions else None,
        "run_attempt": number("GITHUB_RUN_ATTEMPT") if in_actions else None,
    }


def ruleset_fingerprint(source: str) -> str:
    """A short hash of the rules a scan ran, so two reports can be compared."""
    return hashlib.sha256(source.encode("utf-8")).hexdigest()[:12]


def finding_id(repository: Optional[str], finding: Dict[str, Any]) -> str:
    """
    An id that stays the same while the same leak stays in the same file.

    Built from the repository, file, rule, pattern, the redacted match and
    its length, and the identifiers read from the credential itself. Not the
    line number, so a leak keeps its id when code above it moves. Nothing in
    it can be reversed into the secret: the match is already redacted.
    """
    structure = sorted(
        f"{i['type']}={i['value']}" for i in finding["identifiers"] if i["source"] == "structure"
    )
    parts = [
        repository or "",
        finding["file"].replace(os.sep, "/"),
        finding["rule"],
        finding["pattern"],
        finding["match"],
        str(finding["match_length"]),
        *structure,
    ]
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()[:16]


def build_report(
    metadata: Dict[str, Any],
    findings: List[Dict[str, Any]],
    files_scanned: int,
    files_skipped: int,
) -> Dict[str, Any]:
    failing = any(f["severity"] == "error" for f in findings)
    report = dict(metadata)
    report.update(
        {
            "verdict": "fail" if failing else "pass",
            "files_scanned": files_scanned,
            "files_skipped": files_skipped,
            "findings": [],
        }
    )
    for finding in findings:
        finding = dict(finding)
        finding["file"] = finding["file"].replace(os.sep, "/")
        finding["id"] = finding_id(metadata.get("repository"), finding)
        report["findings"].append({field: finding.get(field) for field in _FINDING_FIELDS})
    return report


def load_record_schema() -> List[Dict[str, str]]:
    with open(RECORD_SCHEMA, encoding="utf-8") as schema:
        return json.load(schema)


def to_records(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Flatten a report into rows, one per finding per identifier.

    A finding with no identifiers is one row with the identifier columns
    empty, and a scan with no findings is one row with every finding column
    empty, so every scan leaves a record. Ignored findings (published example
    credentials the allowlist excuses) are left out: they are known not to be
    secrets, and the JSON report still lists them. The line's context is left out:
    it is masked, but a table is kept longer and read more widely than a
    build log, and a secret no rule recognised could still be on the line.
    """
    columns = [c["name"] for c in load_record_schema()]
    scan = {
        "scanned_at": report["scanned_at"],
        "verdict": report["verdict"],
        "ruleset": report["ruleset"],
        "repository": report["repository"],
        "commit_sha": report["commit"],
        "ref": report["ref"],
        "workflow": report["workflow"],
        "run_id": report["run_id"],
        "run_attempt": report["run_attempt"],
    }

    rows = []
    counted = [f for f in report["findings"] if f["severity"] != "ignored"]
    for finding in counted or [None]:
        base = dict(scan)
        if finding is not None:
            base.update(
                {
                    "finding_id": finding["id"],
                    "file": finding["file"],
                    "line_number": finding["line"],
                    "column_number": finding["column"],
                    "rule": finding["rule"],
                    "provider": finding["provider"],
                    "kind": finding["kind"],
                    "description": finding["description"],
                    "importance": finding["importance"],
                    "severity": finding["severity"],
                    "pattern": finding["pattern"],
                    "match_redacted": finding["match"],
                    "match_length": finding["match_length"],
                    "ignored_by": finding["ignored_by"] or None,
                }
            )
        for identifier in (finding or {}).get("identifiers") or [None]:
            row = dict(base)
            if identifier is not None:
                row.update(
                    {
                        "identifier_type": identifier["type"],
                        "identifier_value": identifier["value"],
                        "identifier_source": identifier["source"],
                    }
                )
            rows.append({column: row.get(column) for column in columns})
    return rows
