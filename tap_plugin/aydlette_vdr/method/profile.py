"""The governed profile: every value the method lets a provider choose, and the global defaults it may deviate from.

Pure and Django-free. A profile is a plain dict (a profile node's fields, or a file). `validate` refuses one that is missing
or outside the method (REQ-GOV-1, T18), that enables half of the SSVC overlay (T68), or whose mapping onto the scale does
not cover every level the pinned rules publish (T19). `deviations` names every place a profile departs from the global
defaults, so each output can publish them (REQ-PAI-4).

A profile's `classification` says which grid dimensions hold each declaration field and how their values map onto the
method's vocabulary (`declare.py` reads it). The default reads the plugin's own `aydlette.*` dimensions as stated.

What is global and never in a profile: the classification vocabulary, the fail-safe classification (REQ-PAI-6), the order
of the checks in Figure 7 and the timeframes, which are read from the rules (REQ-RUL-1).
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Iterable
from typing import Any

BANDS: tuple[str, ...] = ("low", "medium", "high", "critical")
TIERS: tuple[str, ...] = ("low", "moderate", "high", "critical")
SCOPES: tuple[str, ...] = ("none", "one", "many")
DATA_FLAGS: tuple[str, ...] = ("public", "internal", "pii", "cui")
EXPOSURE: tuple[str, ...] = ("public-edge", "public-backed", "internal")
#: The fields a declaration reads from dimensions, and the method's values for each. None: free text, read as stated.
DECLARED_FIELDS: dict[str, tuple[str, ...] | None] = {
    "exposure_intent": EXPOSURE,
    "exposure_rationale": None,
    "data": DATA_FLAGS,
    "criticality": TIERS,
    "agency_scope": SCOPES,
    "metadata_reason": None,
}
COMBINING: tuple[str, ...] = ("table",)
#: The severity fallback sets the band only (REQ-PAI-7). A fallback straight to the scale is not offered: it would skip
#: the criticality tier, and with it the fail-safe for unresolved findings (REQ-PAI-6).
FALLBACK_MODES: tuple[str, ...] = ("band",)
#: The method's own lowest level: a fully mitigated finding, or a component that serves no agency. The rules' scale
#: starts above it.
LOWEST = "N0"

#: The fail-safe classification (REQ-PAI-6): PII, CUI, critical and many agencies.
FAIL_SAFE_CLASSIFICATION: dict[str, Any] = {"data": ("pii", "cui"), "criticality": "critical", "agency_scope": "many"}


def _band_shift() -> dict[str, dict[str, str]]:
    """The default combining table: the band moves down one step for each tier below critical, never below low."""
    top = len(TIERS) - 1
    return {tier: {band: BANDS[max(0, b - (top - t))] for b, band in enumerate(BANDS)} for t, tier in enumerate(TIERS)}


#: The global defaults (the paper's Impact section). A profile that changes any of them publishes the change.
GLOBAL_DEFAULTS: dict[str, Any] = {
    "initial": _band_shift(),
    "scale": {
        "low": {"none": "N0", "one": "N1", "many": "N1"},
        "medium": {"none": "N0", "one": "N2", "many": "N2"},
        "high": {"none": "N0", "one": "N3", "many": "N4"},
        "critical": {"none": "N0", "one": "N4", "many": "N5"},
    },
    "combining": "table",
    "severity_fallback": {
        "mode": "band",
        "map": {
            "critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "low",
            "informational": "low",
        },
    },
    "ssvc_overlay": {"automatable_floor": False, "poc_check": False},
    # Each field: the dimensions that hold it, each with null (its values are the method's, read as stated) or a map from
    # the provider's values to the method's. A profile that names a field replaces that field's entry.
    "classification": {fld: {f"aydlette.{fld}": None} for fld in DECLARED_FIELDS},
}  # fmt: skip


class ProfileError(ValueError):
    """A governed profile the method refuses to run on (the build fails, REQ-GOV-1)."""


def merged(profile: dict[str, Any]) -> dict[str, Any]:
    """The profile with every global default it leaves out filled in."""
    out = copy.deepcopy(GLOBAL_DEFAULTS)
    for key, value in profile.items():
        if key == "classification" and isinstance(value, dict):
            out[key].update(copy.deepcopy(value))  # field by field: a field the profile leaves out keeps the default
        else:
            out[key] = copy.deepcopy(value)
    return out


def digest(profile: dict[str, Any]) -> str:
    """sha256 of the profile's canonical JSON, recorded in every output beside its version (REQ-GOV-1). Pass the merged
    profile: the defaults it leaves out decide ratings too, so a change to them must change the digest."""
    return hashlib.sha256(json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validate(profile: dict[str, Any] | None, rules_levels: Iterable[str]) -> dict[str, Any]:
    """Return the merged profile, or raise `ProfileError` naming the first thing wrong with it.

    `rules_levels` is the impact scale the pinned rules publish, lowest first (for example N1 to N5). The method's own
    lowest level (N0, for a fully mitigated finding or a component serving no agency) may appear in the mapping too.
    """
    if not profile:
        raise ProfileError("no governed profile: the method does not run without one (REQ-GOV-1, T18)")
    for key in ("profile_id", "version"):
        if not isinstance(profile.get(key), str) or not profile[key].strip():
            raise ProfileError(f"the profile has no {key}")
    p = merged(profile)

    theta = p.get("theta")
    if isinstance(theta, bool) or not isinstance(theta, int | float) or not 0 < theta <= 1:
        raise ProfileError("theta is governed and has no default: set a number in (0, 1] (REQ-LEV-2)")
    if not isinstance(p.get("theta_rationale"), str) or not p["theta_rationale"].strip():
        raise ProfileError("theta must be published with its rationale (REQ-LEV-2)")

    if p["combining"] not in COMBINING:
        raise ProfileError(f"combining must be one of {', '.join(COMBINING)}")
    for tier in TIERS:
        for band in BANDS:
            if p["initial"].get(tier, {}).get(band) not in BANDS:
                raise ProfileError(f"initial.{tier}.{band} must be one of {', '.join(BANDS)}")

    levels = list(rules_levels)
    mapped: set[str] = set()
    for band in BANDS:
        for scope in SCOPES:
            level = p["scale"].get(band, {}).get(scope)
            if level != LOWEST and level not in levels:
                raise ProfileError(
                    f"scale.{band}.{scope} is {level!r}, not {LOWEST} or a level of the pinned rules ({', '.join(levels)})"
                )
            mapped.add(level)
    unmapped = [lv for lv in levels if lv not in mapped]
    if unmapped:
        raise ProfileError(f"the scale mapping never places a finding at {', '.join(unmapped)}: cover it (T19)")

    fb = p["severity_fallback"]
    if fb.get("mode") not in FALLBACK_MODES:
        raise ProfileError(f"severity_fallback.mode must be one of {', '.join(FALLBACK_MODES)}")
    if not isinstance(fb.get("map"), dict) or not fb["map"]:
        raise ProfileError("severity_fallback.map must name at least one scanner severity")
    for sev, value in fb["map"].items():
        if value not in BANDS:
            raise ProfileError(f"severity_fallback.map.{sev} must be one of {', '.join(BANDS)}")

    overlay = p["ssvc_overlay"]
    if bool(overlay.get("automatable_floor")) != bool(overlay.get("poc_check")):
        raise ProfileError("the SSVC overlay applies both of its changes or neither (REQ-LEV-8, T68)")

    fresh = p.get("observer_freshness_hours", 24)
    if isinstance(fresh, bool) or not isinstance(fresh, int) or not 1 <= fresh <= 24:
        raise ProfileError("observer_freshness_hours must be 1 to 24: observers run at least daily (REQ-IRV-3)")
    feed_age = p.get("feed_max_age_hours", 48)
    if isinstance(feed_age, bool) or not isinstance(feed_age, int) or feed_age < 1:
        raise ProfileError("feed_max_age_hours must be a whole number of hours, at least 1 (T52)")
    margin = p.get("likely_overdue_margin_hours", 0)
    if isinstance(margin, bool) or not isinstance(margin, int) or margin < 0:
        raise ProfileError("likely_overdue_margin_hours must be a whole number of hours, at least 0 (REQ-DLN-2)")
    _check_classification(p["classification"])
    return p


def _check_classification(classification: Any) -> None:
    """Refuse a classification that names a field the method does not read, or maps a value onto anything but the
    method's vocabulary. A value the map leaves out is not refused here: the reader drops it and names it."""
    if not isinstance(classification, dict):
        raise ProfileError("classification must map each declaration field to the dimensions that hold it")
    for fld, dims in classification.items():
        if fld not in DECLARED_FIELDS:
            raise ProfileError(f"classification.{fld} is not a declaration field ({', '.join(DECLARED_FIELDS)})")
        if not isinstance(dims, dict) or not dims:
            raise ProfileError(f"classification.{fld} must name at least one dimension")
        allowed = DECLARED_FIELDS[fld]
        for dim, values in dims.items():
            if not isinstance(dim, str) or not dim.strip():
                raise ProfileError(f"classification.{fld} names a dimension with no name")
            if values is None:
                continue
            if allowed is None:
                raise ProfileError(f"classification.{fld}: {fld} is free text, so {dim} takes null, not a value map")
            if not isinstance(values, dict) or not values:
                raise ProfileError(f"classification.{fld}: {dim} takes null or a map of its values to the method's")
            for value, target in values.items():
                if target not in allowed:
                    raise ProfileError(
                        f"classification.{fld}: {dim}={value} maps to {target!r}, not one of {', '.join(allowed)}"
                    )


def deviations(profile: dict[str, Any]) -> list[str]:
    """Each place the merged profile departs from a global default, as a dotted path (REQ-PAI-4)."""
    p = merged(profile)
    out: list[str] = []

    def walk(default: Any, actual: Any, path: str) -> None:
        if isinstance(default, dict) and isinstance(actual, dict):
            for key in sorted(set(default) | set(actual)):
                walk(default.get(key), actual.get(key), f"{path}.{key}" if path else key)
        elif default != actual:
            out.append(path)

    for key, default in GLOBAL_DEFAULTS.items():
        if key == "classification":  # dimension names hold dots, so a deviation is named by its field
            out += [f"{key}.{fld}" for fld in sorted(set(default) | set(p[key])) if default.get(fld) != p[key].get(fld)]
        else:
            walk(default, p[key], key)
    return out
