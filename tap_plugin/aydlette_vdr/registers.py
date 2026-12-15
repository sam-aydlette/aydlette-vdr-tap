"""Reading a provider's register: one JSON document a provider publishes and a collector reads. No Django import.

A register is the provider's own record of something the method needs decided by a person: check records here, finding
decisions in an adapter. The reader never fills in what the register leaves out, and a register it cannot read fails the
run, so the grid is never changed from a document that was only partly understood.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

MAX_BYTES = 4 * 1024 * 1024
TIMEOUT_SECONDS = 20


class RegisterError(ValueError):
    """A register the reader refuses: the run fails and nothing on the grid changes."""


def fetch_register(url: str, *, user_agent: str = "aydlette-vdr-tap") -> Any:
    """The JSON document at `url`. HTTPS only, no redirect to another scheme, and a size cap."""
    if urlsplit(url).scheme != "https":
        raise RegisterError("the register URL is not https")
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": user_agent})  # noqa: S310 (https checked above)
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        if urlsplit(response.geturl()).scheme != "https":
            raise RegisterError("the register URL redirected away from https")
        body = response.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise RegisterError(f"the register is larger than {MAX_BYTES} bytes")
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise RegisterError(f"the register is not JSON: {exc}") from exc


def field(record: Mapping[str, Any], name: str, names: Mapping[str, str] | None = None) -> Any:
    """A record's value for the method's field `name`, read from the register's own name for it when `names` gives one.
    A dotted name reads a nested object (`applies_to.check_ids`). A missing field is None."""
    value: Any = record
    for part in str((names or {}).get(name) or name).split("."):
        if not isinstance(value, Mapping) or part not in value:
            return None
        value = value[part]
    return value
