"""What the method reads from a severity vector (CVSS 3.0, 3.1 or 4.0). Pure and Django-free.

Only the access facts the FRD-LEV floor needs come from the vector: reachable over the network, needs no privileges,
needs no user interaction (Figure 7). Impact reads the base score's band, not the vector (REQ-PAI-7).

A vector that is missing, malformed or missing a Base metric is no vector, and an absent reading is never taken as
evidence of safety.
"""

from __future__ import annotations

from dataclasses import dataclass

_CIA = "NLH"
_BASE: dict[str, dict[str, str]] = {
    "3.0": {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": _CIA, "I": _CIA, "A": _CIA},
    "3.1": {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": _CIA, "I": _CIA, "A": _CIA},
    "4.0": {
        "AV": "NALP",
        "AC": "LH",
        "AT": "NP",
        "PR": "NLH",
        "UI": "NPA",
        "VC": "HLN",
        "VI": "HLN",
        "VA": "HLN",
        "SC": "HLN",
        "SI": "HLN",
        "SA": "HLN",
    },  # fmt: skip
}


@dataclass(frozen=True)
class Vector:
    version: str
    network: bool
    privileges: bool  # True when the attack needs privileges
    user_interaction: bool  # True when the attack needs a user to act


def parse(vector: str | None) -> Vector | None:
    """The reading of a CVSS vector string, or None when it is not a complete, valid Base vector."""
    if not isinstance(vector, str) or not vector.strip():
        return None
    parts = vector.strip().split("/")
    prefix = parts[0]
    if not prefix.startswith("CVSS:"):
        return None
    version = prefix.removeprefix("CVSS:")
    required = _BASE.get(version)
    if required is None:
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep or not key or key in metrics:
            return None
        metrics[key] = value
    if any(metrics.get(key, "") == "" or metrics[key] not in values for key, values in required.items()):
        return None
    return Vector(
        version=version,
        network=metrics["AV"] == "N",
        privileges=metrics["PR"] != "N",
        user_interaction=metrics["UI"] != "N",
    )


def with_environmental(vector: str, modified: dict[str, str]) -> str:
    """The Base vector with this method's Environmental metrics appended (`MAV:A`, `MPR:L`), in the syntax CVSS 3.x and
    4.0 share for them. Any Environmental, Threat or Supplemental metric the record carries is dropped: it describes the
    publisher's environment, not this one, and the method never reads it."""
    parts = vector.strip().split("/")
    base = _BASE[parts[0].removeprefix("CVSS:")]
    kept = [p for p in parts[1:] if p.partition(":")[0] in base]
    return "/".join([parts[0], *kept, *(f"{k}:{v}" for k, v in modified.items())])
