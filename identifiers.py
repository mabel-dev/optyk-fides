"""
What a finding says about whose credential it is.

A secret on its own rarely says who it belongs to, but its structure and the
code around it often do: an AWS access key id, the client_email of a service
account key file, the host in a connection string, the bucket the next line
reads from. Those identifiers are what let a finding be matched to a cloud
inventory to say "this key belongs to that account". Fides doesn't do that
itself: Optyk does, for Google service account keys, from the saved rows.

Nothing here returns the secret. Every identifier is either something the
credential carries in the clear by design (a key id, a username, a host) or a
name found near it. Each is tagged with where it came from:

  structure   read from the credential itself or the document it sits in,
              such as the service account key file a private key is part of.
              A match on one of these is exact.
  context     found in the lines around the finding. A match on one of these
              is a lead, not proof.
"""

from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple

import tyran

# Lines either side of a finding searched for context identifiers.
CONTEXT_LINES = 5

# Lines either side searched for the service account key file a finding sits
# in. A pretty-printed key file is about 13 lines; a compact one is 1.
DOCUMENT_LINES = 15

Identifier = Dict[str, str]


def _regex(pattern: bytes) -> tyran.Regex:
    """Not thread-safe, as a tyran.Regex is not."""
    return tyran.Regex(tyran.compile(pattern))


def _group(regex: tyran.Regex, data: bytes, group: int = 1) -> Optional[str]:
    """A group of the first match, or None if there is no match."""
    value = regex.extract(data, group)
    return None if value is None else value.decode("utf-8", errors="replace")


def _every(regex: tyran.Regex, data: bytes) -> List[str]:
    """Group 1 of every match."""
    return [
        data[groups[1][0] : groups[1][1]].decode("utf-8", errors="replace")
        for groups in regex.findall(data)
    ]


# --- structure: the credential names itself -----------------------------

# For rules of kind "identifier", the pattern that matched and the type of
# identifier its value is. The value is the whole match unless the regex
# has a group, in which case it is the group.
_SELF_IDENTIFYING = {
    "$aws_access_key": ("aws_access_key_id", None),
    "$gcp_private_key_id": ("gcp_service_account_key_id", _regex(rb'"([0-9a-f]{40})"')),
    "$digitalocean_spaces_key": ("digitalocean_spaces_key_id", None),
    "$scaleway_access_key": ("scaleway_access_key_id", None),
    "$twilio_api_key": ("twilio_api_key_sid", None),
}

# scheme://user:password@host -- only user and host are taken
_URI = _regex(rb"(?i)^([a-z][a-z0-9+.\-]*)://([^:/@\s]+):[^@\s]+@([a-z0-9.\-]+)")
_SLACK_WEBHOOK = _regex(rb"/services/(T[A-Za-z0-9_]+)/")
_TELEGRAM = _regex(rb"^([0-9]{8,10}):")
_DISCORD_WEBHOOK = _regex(rb"/webhooks/([0-9]{17,20})/")
_SENTRY_DSN = _regex(rb"@([0-9A-Za-z.\-]+)/([0-9]{1,10})")

# A Google service account key file, and the fields that name its account.
_SERVICE_ACCOUNT_TYPE = _regex(rb'"type"\s*:\s*"service_account"')
_SERVICE_ACCOUNT_FIELDS = [
    ("gcp_service_account_key_id", _regex(rb'"private_key_id"\s*:\s*"([0-9a-f]{40})"')),
    ("gcp_service_account_email", _regex(rb'"client_email"\s*:\s*"([^"\s]+@[^"\s]+)"')),
    ("gcp_project_id", _regex(rb'"project_id"\s*:\s*"([a-z][a-z0-9\-]{4,28}[a-z0-9])"')),
]

# --- context: names in the surrounding code ------------------------------

_CONTEXT_PATTERNS = [
    (
        "gcp_service_account_email",
        _regex(rb"\b([a-z0-9][a-z0-9\-]*@[a-z0-9][a-z0-9.\-]*\.gserviceaccount\.com)\b"),
    ),
    ("gcp_project_id", _regex(rb"\bprojects/([a-z][a-z0-9\-]{4,28}[a-z0-9])\b")),
    (
        "gcp_project_id",
        _regex(
            rb"(?i)\bproject(?:[_\-]?id)?['\"]?\s*[:=]\s*['\"]([a-z][a-z0-9\-]{4,28}[a-z0-9])['\"]"
        ),
    ),
    (
        "gcp_project_id",
        _regex(
            rb"^\s*(?:export\s+)?[A-Z_]*PROJECT[A-Z_]*=['\"]?([a-z][a-z0-9\-]{4,28}[a-z0-9])['\"]?\s*$"
        ),
    ),
    ("gcs_bucket", _regex(rb"\bgs://([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])")),
    ("s3_bucket", _regex(rb"\bs3://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])")),
    ("s3_bucket", _regex(rb"\barn:aws[a-z\-]*:s3:::([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])")),
    ("aws_account_id", _regex(rb"\barn:aws[a-z\-]*:[a-z0-9\-]+:[a-z0-9\-]*:([0-9]{12}):")),
]

# The name a value is assigned to: `NAME = `, `"name": `, `name: `, `NAME=`.
_ASSIGNMENT = _regex(rb"([A-Za-z_][A-Za-z0-9_.\-]*)['\"]?\s*(?::=|=>|[:=])\s*")
_LEADING_ASSIGNMENT = _regex(rb"^([A-Za-z_][A-Za-z0-9_.\-]*)['\"]?\s*(?::=|=>|[:=])")


def _add(found: List[Identifier], kind: str, value: Optional[str], source: str) -> None:
    if value and not any(i["type"] == kind and i["value"] == value for i in found):
        found.append({"type": kind, "value": value, "source": source})


def _from_value(pattern: str, value: str, found: List[Identifier]) -> None:
    """Identifiers the matched credential carries in the clear."""
    data = value.encode("utf-8")
    if pattern in _SELF_IDENTIFYING:
        kind, regex = _SELF_IDENTIFYING[pattern]
        _add(found, kind, value if regex is None else _group(regex, data), "structure")
    elif pattern in ("$password_in_uri", "$mongodb_uri"):
        _add(found, "username", _group(_URI, data, 2), "structure")
        _add(found, "host", (_group(_URI, data, 3) or "").lower(), "structure")
    elif pattern == "$slack_webhook":
        _add(found, "slack_team_id", _group(_SLACK_WEBHOOK, data), "structure")
    elif pattern == "$telegram_bot_token":
        _add(found, "telegram_bot_id", _group(_TELEGRAM, data), "structure")
    elif pattern == "$discord_webhook":
        _add(found, "discord_webhook_id", _group(_DISCORD_WEBHOOK, data), "structure")
    elif pattern == "$sentry_dsn":
        _add(found, "sentry_host", (_group(_SENTRY_DSN, data, 1) or "").lower(), "structure")
        _add(found, "sentry_project_id", _group(_SENTRY_DSN, data, 2), "structure")


def _window(lines: List[str], index: int, before: int, after: int) -> List[bytes]:
    return [line.encode("utf-8") for line in lines[max(0, index - before) : index + after + 1]]


def _from_service_account_file(lines: List[str], index: int, found: List[Identifier]) -> None:
    """
    If the finding sits in a Google service account key file, the file's own
    fields name the account. Read from the nearest occurrence of each field,
    so two key files in one document are not mixed up.
    """
    window_start = max(0, index - DOCUMENT_LINES)
    window = _window(lines, index, DOCUMENT_LINES, DOCUMENT_LINES)
    if not any(_SERVICE_ACCOUNT_TYPE.is_match(line) for line in window):
        return
    for kind, pattern in _SERVICE_ACCOUNT_FIELDS:
        best: Optional[Tuple[int, str]] = None
        for offset, line in enumerate(window):
            for value in _every(pattern, line):
                distance = abs(window_start + offset - index)
                if best is None or distance < best[0]:
                    best = (distance, value)
        if best:
            _add(found, kind, best[1], "structure")


def _from_context(lines: List[str], index: int, found: List[Identifier]) -> None:
    for line in _window(lines, index, CONTEXT_LINES, CONTEXT_LINES):
        for kind, pattern in _CONTEXT_PATTERNS:
            for value in _every(pattern, line):
                _add(found, kind, value, "context")


def _variable_name(line: str, start: int, value: str) -> Optional[str]:
    """
    The name the secret is assigned to on its own line, if any: the last
    assignment before the match, or the one the match itself begins with
    (patterns such as $aws_secret_key take the name in with the value).
    """
    names = _every(_ASSIGNMENT, line[:start].encode("utf-8"))
    if names:
        return names[-1]
    return _group(_LEADING_ASSIGNMENT, value.encode("utf-8"))


def extract(pattern: str, value: str, lines: List[str], index: int, start: int) -> List[Identifier]:
    """
    Everything that says whose credential a finding is.

    pattern  the pattern that matched, such as "$aws_access_key"
    value    the matched text. Used to read identifiers out of it, never
             returned.
    lines    the file, one entry per line
    index    the finding's line, counted from 0
    start    the character offset of the match within that line
    """
    found: List[Identifier] = []
    _from_value(pattern, value, found)
    _from_service_account_file(lines, index, found)
    _from_context(lines, index, found)

    name = _variable_name(lines[index], start, value) if 0 <= index < len(lines) else None
    if name:
        _add(found, "variable", name, "context")

    # A self-identifying match is a public id, so it may be returned whole.
    # For anything else, never hand back the secret or a value containing it,
    # whatever a pattern above happened to catch.
    if pattern in _SELF_IDENTIFYING:
        return found
    return [i for i in found if value not in i["value"]]
