"""Four-way observation first, then a separate lock and publication check."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Literal

from .contracts import Build, Inventory, Json, Packet, Witness, digest

RULES = {
    "R1": "Inventory membership disagrees with its declared scope",
    "R2": "Strong content identities conflict or cannot be compared",
    "R3": "Unresolved or duplicated component identity",
    "R4": "Wrong build, stale baseline, expired approval or delivery mismatch",
    "R5": "Incomplete evidence, missing strong hashes or unavailable authority",
}
WEIGHTS = {"R1": 65, "R2": 95, "R3": 75, "R4": 90, "R5": 80}


def summary(rules: set[str]) -> Json:
    return dict(
        decision="hold" if rules else "review",
        rules=sorted(rules),
        risk=min(100, sum(WEIGHTS[k] for k in rules)),
        weights={k: WEIGHTS[k] for k in sorted(rules)},
    )


def keys(inv: Inventory) -> set[str]:
    return {row.purl for row in inv.items}


def delta(left: set[str], right: set[str]) -> Json:
    return {"add": sorted(right - left), "remove": sorted(left - right)}


def observe(a0: Inventory, b0: Inventory, a1: Inventory, b1: Inventory) -> Json:
    """No lock input. Infer release membership independently of the witness."""
    a, b, c, d = map(keys, (a0, b0, a1, b1))
    previous = a | b
    current = c | d
    patterns: Counter[str] = Counter()
    differences: list[Json] = []
    for key in sorted(previous | current):
        bits = "".join("1" if key in group else "0" for group in (a, b, c, d))
        patterns[bits] += 1
        if bits == "1111":
            continue
        if key not in previous:
            cause = "release_add"
        elif key not in current:
            cause = "release_remove"
        elif (key in a) != (key in c) or (key in b) != (key in d):
            cause = "visibility_transition"
        else:
            cause = "persistent_profile_difference"
        diagonal = "same" if (key in a) == (key in d) else ("add" if key in d else "remove")
        differences.append(dict(purl=key, pattern=bits, cause=cause, diagonal=diagonal))
    return dict(
        release=delta(previous, current),
        diagonal=delta(a, d),
        delivery=delta(b, d),
        patterns=dict(sorted(patterns.items())),
        explanations=differences,
    )


def expected(build: Build, scope: Literal["all", "runtime"]) -> set[str]:
    return {i.purl for i in build.lock.items if scope == "all" or i.runtime}


def inspect(packet: Packet) -> Json:
    old, new = packet.before, packet.after
    observed = observe(old.full, old.target, new.full, new.target)
    flags: set[str] = set()
    findings: list[Json] = []

    def flag(rule: str, source: str, reason: str, **detail: object) -> None:
        flags.add(rule)
        findings.append(dict(rule=rule, source=source, reason=reason, **detail))

    if not packet.complete:
        flag("R5", "bundle", "completeness_not_attested")
    if (
        old.lock.subject.rsplit("@", 1)[0] != new.lock.subject.rsplit("@", 1)[0]
        or old.identity() == new.identity()
    ):
        flag("R4", "bundle", "unrelated_or_identical_builds")
    if old.target.format != new.target.format:
        flag("R4", "bundle", "target_format_changed_during_control")
    marks: dict[str, set[str]] = defaultdict(set)
    gaps: dict[str, Json] = {}
    for stage, build in [("before", old), ("after", new)]:
        if not build.lock.items:
            flag("R5", stage, "empty_lock")
        sources: list[tuple[str, Inventory | Witness]] = [
            ("full", build.full),
            ("target", build.target),
            ("lock", build.lock),
        ]
        for label, evidence in sources:
            source = stage + "." + label
            if evidence.subject != build.lock.subject:
                flag("R4", source, "subject_mismatch")
            for issue in evidence.issues:
                flag("R3", source, issue.reason, index=issue.index, token=issue.token)
            missing = set()
            for row in evidence.items:
                if row.fingerprint is None:
                    missing.add(row.purl)
                else:
                    marks[row.purl].add(row.fingerprint)
            if missing:
                flag("R5", source, "strong_hash_missing", purls=sorted(missing))
            if isinstance(evidence, Inventory):
                dup = sorted(k for k, n in Counter(r.purl for r in evidence.items).items() if n > 1)
                if dup:
                    flag("R3", source, "multiple_claims", purls=dup)
                scope = packet.scope if label == "target" else "all"
                gap = delta(keys(evidence), expected(build, scope))
                gaps[source] = gap
                if gap["add"] or gap["remove"]:
                    flag(
                        "R1",
                        source,
                        "membership_gap",
                        missing=len(gap["add"]),
                        extra=len(gap["remove"]),
                    )
    for key in sorted(marks):
        values = marks[key]
        if len(values) > 1:
            reason = (
                "incomparable_algorithms"
                if len({h.split(":")[0] for h in values}) == len(values)
                else "content_conflict"
            )
            flag("R2", "bundle", reason, purl=key, values=sorted(values))
    target_delta = observed["delivery"]
    patch = {
        "schema_version": "1",
        "from": old.target.file,
        "to": new.target.file,
        "scope": packet.scope,
        "subject": new.target.subject,
        **target_delta,
    }
    return dict(
        schema_version="1",
        product=packet.product,
        reference=packet.pin(),
        scope=packet.scope,
        **summary(flags),
        findings=findings,
        gaps=gaps,
        observation=observed,
        patch=None if flags else patch,
        patch_digest=None if flags else digest(patch),
    )


def readback(packet: Packet) -> Json:
    target = packet.after.target
    return {
        "file": target.file,
        "subject": target.subject,
        "lock": packet.after.lock.file,
        "projection": digest(target.model_dump()),
    }
