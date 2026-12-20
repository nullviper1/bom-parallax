"""Offline npm projection. No lookup, inference by basename or fetching referenced URLs."""

from __future__ import annotations

import base64
import re
from collections import Counter
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote

from .contracts import (
    PURL_RE,
    Build,
    Declared,
    Inventory,
    Item,
    Json,
    Packet,
    Problem,
    Scope,
    Witness,
    digest,
    document,
)


def coordinate(name: Any, version: Any) -> str:
    if type(name) is not str or type(version) is not str:
        raise ValueError("identity")
    value = "pkg:npm/" + name.replace("@", "%40") + "@" + version
    if (
        not re.fullmatch(PURL_RE, value)
        or len(value) > 320
        or "%" in name
        or any(p in {".", ".."} for p in name.lstrip("@").split("/"))
    ):
        raise ValueError("identity")
    return value


def canonical(value: Any) -> str:
    if type(value) is not str or not value.startswith("pkg:npm/") or any(c in value for c in "?#"):
        raise ValueError("identity")
    name, sep, version = value[8:].rpartition("@")
    if not sep or not name or re.search(r"%2f|%5c", name, re.I):
        raise ValueError("identity")
    return coordinate(unquote(name, errors="strict"), unquote(version, errors="strict"))


def fingerprint(raw: Any, spdx: bool) -> str | None:
    if type(raw) is not list:
        raise ValueError("hash")
    claims: dict[str, str] = {}
    for row in raw:
        name = row["algorithm" if spdx else "alg"].lower().replace("-", "")
        if name not in ("sha256", "sha512"):
            continue
        value = row["checksumValue" if spdx else "content"].lower()
        if (
            not re.fullmatch("[0-9a-f]{" + str(64 if name == "sha256" else 128) + "}", value)
            or name in claims
        ):
            raise ValueError("hash")
        claims[name] = name + ":" + value
    if len(claims) > 1:
        raise ValueError("multiple strong algorithms outside profile")
    return claims.get("sha512", claims.get("sha256"))


def claim(row: Json, spdx: bool, root: bool = False) -> str:
    if spdx:
        purls = [
            r["referenceLocator"]
            for r in row.get("externalRefs", [])
            if r.get("referenceType") == "purl"
        ]
        if len(purls) != 1:
            raise ValueError("identity")
        key = canonical(purls[0])
        expected = coordinate(row["name"], row["versionInfo"])
    else:
        key = canonical(row["purl"])
        name = row.get("name")
        if root:
            # npm can use the local directory as the root display name.
            name = unquote(key[8:].rsplit("@", 1)[0])
        elif row.get("group") and not str(name).startswith("@"):
            name = row["group"] + "/" + name
        expected = coordinate(name, row["version"])
    if key != expected:
        raise ValueError("identity")
    return key


def issue(
    i: int,
    raw: Any,
    reason: Literal["identity", "hash", "duplicate_reference", "unsupported", "path", "nested"],
) -> Problem:
    return Problem(index=i, reason=reason, token=digest(raw))


def inventory(path: Path, spdx: bool) -> Inventory:
    h, data = document(path)
    issues: list[Problem] = []
    items: list[Item] = []
    if spdx:
        if data.get("spdxVersion") != "SPDX-2.3" or data.get("SPDXID") != "SPDXRef-DOCUMENT":
            raise ValueError("unsupported SPDX")
        field = "SPDXID"
        roots = data["documentDescribes"]
        rows = data["packages"]
        if not isinstance(roots, list) or len(roots) != 1 or not isinstance(rows, list):
            raise ValueError("one root required")
        matches = [r for r in rows if r.get(field) == roots[0]]
        if len(matches) != 1:
            raise ValueError("ambiguous document root")
        root = matches[0]
        fmt = "SPDX-2.3"
        if data.get("externalDocumentRefs"):
            issues.append(issue(0, data["externalDocumentRefs"], "unsupported"))
    else:
        if data.get("bomFormat") != "CycloneDX" or data.get("specVersion") not in ("1.5", "1.6"):
            raise ValueError("unsupported CycloneDX")
        fmt = "CycloneDX-" + data["specVersion"]
        field = "bom-ref"
        root = data["metadata"]["component"]
        rows = data["components"]
        if root.get("components") or data.get("services") or data.get("formulation"):
            issues.append(issue(0, root, "nested"))
    if (
        not isinstance(rows, list)
        or len(rows) > 5000 + int(spdx)
        or not isinstance(root.get(field), str)
        or not root[field]
    ):
        raise ValueError("invalid component list")
    subject = claim(root, spdx, True)
    seen = {root[field]}
    for i, row in enumerate(rows):
        if row is root:
            continue
        try:
            ref = row.get(field)
            if type(ref) is not str or not ref or ref in seen:
                issues.append(issue(i, row, "duplicate_reference"))
            else:
                seen.add(ref)
            if row.get("components") or row.get("pedigree"):
                issues.append(issue(i, row, "nested"))
            key = claim(row, spdx)
            try:
                mark = fingerprint(row.get("checksums" if spdx else "hashes", []), spdx)
            except (ValueError, AttributeError, TypeError, KeyError):
                issues.append(issue(i, row, "hash"))
                mark = None
            items.append(Item(purl=key, fingerprint=mark))
        except (ValueError, TypeError, KeyError, AttributeError):
            issues.append(issue(i, row, "identity"))
    return Inventory.model_validate(
        dict(subject=subject, file=h, format=fmt, items=items, issues=issues)
    )


def integrity(raw: Any) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    alg, _, payload = raw.partition("-")
    if alg not in ("sha256", "sha512"):
        return None
    binary = base64.b64decode(payload, validate=True)
    if len(binary) != (32 if alg == "sha256" else 64):
        raise ValueError("hash")
    return alg + ":" + binary.hex()


def witness(path: Path) -> Witness:
    h, data = document(path)
    packages = data["packages"]
    if (
        type(data.get("lockfileVersion")) is not int
        or data["lockfileVersion"] not in (2, 3)
        or not isinstance(packages, dict)
        or len(packages) > 100001
    ):
        raise ValueError("expected npm lockfile v2 or v3")
    root = packages[""]
    subject = coordinate(root["name"], root["version"])
    issues = []
    if coordinate(data["name"], data["version"]) != subject:
        issues.append(issue(0, root, "identity"))
    counts: Counter[tuple[str, str | None, bool]] = Counter()
    for i, (path_key, row) in enumerate(packages.items()):
        if not path_key:
            continue
        try:
            if not re.fullmatch(
                r"(?:node_modules/(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+/)*node_modules/(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+",
                path_key,
            ):
                issues.append(issue(i, path_key, "path"))
                continue
            # npm aliases keep the underlying registry name explicitly in the lock row.
            name = row.get("name", path_key.rsplit("node_modules/", 1)[-1])
            if row.get("link") or type(row.get("dev", False)) is not bool:
                issues.append(issue(i, row, "unsupported"))
                continue
            key = coordinate(name, row["version"])
            mark = integrity(row.get("integrity"))
            counts[key, mark, not row.get("dev", False)] += 1
        except (ValueError, TypeError, AttributeError, KeyError):
            issues.append(issue(i, row, "identity"))
    items = [
        Declared(purl=k, fingerprint=m, runtime=r, copies=n) for (k, m, r), n in counts.items()
    ]
    return Witness(file=h, subject=subject, items=items, issues=issues)


def build(folder: Path, scope: Scope) -> Build:
    return Build(
        full=inventory(folder / "spdx.json", True),
        target=inventory(
            folder / ("cyclonedx-prod.json" if scope == "runtime" else "cyclonedx.json"), False
        ),
        lock=witness(folder / "package-lock.json"),
    )


def collect(product: str, before: Path, after: Path, scope: Scope, complete: bool) -> Packet:
    return Packet(
        schema_version="1",
        product=product,
        scope=scope,
        complete=complete,
        before=build(before, scope),
        after=build(after, scope),
    )
