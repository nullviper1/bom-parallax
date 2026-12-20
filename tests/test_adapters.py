"""Pinned v1 parser and matrix regression cases."""

import itertools
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from parallax.adapters import canonical, collect, integrity, inventory, witness
from parallax.contracts import Json, Packet, encode, read
from parallax.engine import inspect, observe
from scripts.verify import classify, comparable

FIX = Path("fixtures")
CASES = json.loads((FIX / "benchmark_data.json").read_bytes())


@pytest.mark.parametrize("case", CASES, ids=[d["case"] for d in CASES])
def test_regression(case: Json) -> None:
    rules = classify(case["record"])
    assert rules == case["expected"]
    if rules != ["invalid"]:
        result = inspect(Packet.model_validate(case["record"]))
        assert (result["patch"] is None) == bool(rules)
        assert result["risk"] == min(100, sum(result["weights"].values()))


@pytest.mark.parametrize(
    "value",
    ["pkg:npm/@group/tool@1.0.0", "pkg:npm/%40group/tool@1.0.0", "pkg:npm/%40group/%74ool@1.0.0"],
)
def test_namespace(value: str) -> None:
    assert canonical(value) == "pkg:npm/%40group/tool@1.0.0"


@pytest.mark.parametrize(
    "value",
    [
        "pkg:pypi/tool@1",
        "pkg:npm/a%2ftool@1",
        "pkg:npm/%2540group/tool@1",
        "pkg:npm/tool",
        "pkg:npm/tool@",
        "pkg:npm/a@1?source=other",
        "pkg:npm/a@1#dir",
        "pkg:npm/..@1",
        "pkg:npm/a@1%23foo",
        "pkg:npm/%40group/a@1%20",
        "pkg:npm/a@latest",
    ],
)
def test_unclear(value: str) -> None:
    with pytest.raises(ValueError):
        canonical(value)


def test_exact_presence_patterns() -> None:
    p = collect("staff", FIX / "before", FIX / "after", "all", True)
    sample = p.before.full
    item = sample.items[0]
    for bits in itertools.product([False, True], repeat=4):
        a, b, c, d = [sample.model_copy(update={"items": [item] if bit else []}) for bit in bits]
        result = observe(a, b, c, d)
        x, y, w, z = bits
        assert bool(result["release"]["add"]) == (not (x or y) and (w or z))
        assert bool(result["release"]["remove"]) == ((x or y) and not (w or z))
        assert bool(result["diagonal"]["remove"]) == (x and not z)
        assert bool(result["delivery"]["add"]) == (z and not y)
        if any(bits):
            assert result["patterns"] == {"".join(str(int(b)) for b in bits): 1}


def test_qualified_identity_is_not_dropped(tmp_path: Path) -> None:
    data = read(FIX / "after/cyclonedx.json")
    row = data["components"][0]
    row["purl"] += "?vcs_url=local"
    path = tmp_path / "source"
    path.write_bytes(encode(data))
    doc = inventory(path, False)
    assert len(doc.issues) == 1 and doc.issues[0].index == 0
    assert "vcs_url" not in doc.model_dump_json()


@pytest.mark.parametrize(
    "variant", ["nested", "repeat", "hash", "name", "root", "version", "groups", "duplicate_hash"]
)
def test_cdx(variant: str, tmp_path: Path) -> None:
    d = read(FIX / "after/cyclonedx.json")
    row = d["components"][0]
    match variant:
        case "nested":
            row["components"] = [{"name": "x"}]
        case "repeat":
            row["bom-ref"] = d["components"][1]["bom-ref"]
        case "hash":
            row["hashes"][0]["content"] = "xyz"
        case "name":
            row["name"] = "other"
        case "root":
            del d["metadata"]["component"]["bom-ref"]
        case "version":
            d["specVersion"] = "2.0"
        case "groups":
            d["specVersion"] = "1.6"
            row.update(group="@team", purl="pkg:npm/%40team/parser@1.1.0")
        case "duplicate_hash":
            row["hashes"].append(row["hashes"][0])
    path = tmp_path / "raw"
    path.write_bytes(encode(d))
    if variant in ("root", "version"):
        with pytest.raises(ValueError):
            inventory(path, False)
    elif variant == "groups":
        assert inventory(path, False).items[0].purl.startswith("pkg:npm/%40team/")
    else:
        assert inventory(path, False).issues


@pytest.mark.parametrize("variant", ["external", "duplicate", "root", "ambiguous", "wrong_type"])
def test_spdx(variant: str, tmp_path: Path) -> None:
    d = read(FIX / "after/spdx.json")
    row = d["packages"][1]
    match variant:
        case "external":
            d["externalDocumentRefs"] = [{}]
        case "duplicate":
            row["externalRefs"].append(row["externalRefs"][0])
        case "root":
            d["documentDescribes"] = []
        case "ambiguous":
            d["packages"].append(d["packages"][0])
        case "wrong_type":
            d["spdxVersion"] = "SPDX-2.1"
    path = tmp_path / "raw"
    path.write_bytes(encode(d))
    if variant in ("external", "duplicate"):
        assert inventory(path, True).issues
    else:
        with pytest.raises(ValueError):
            inventory(path, True)


def test_lock_alias_multiplicity_and_bad_rows(tmp_path: Path) -> None:
    d = read(FIX / "before/package-lock.json")
    packages = d["packages"]
    packages["node_modules/alias"] = packages["node_modules/parser"]
    path = tmp_path / "lock"
    path.write_bytes(encode(d))
    assert any(i.copies == 2 for i in witness(path).items)
    packages.update(
        {
            "workspace/x": {},
            "node_modules/my-link": {"link": True},
            "node_modules/bad": {"name": "@", "version": "1"},
        }
    )
    path.write_bytes(encode(d))
    assert {i.reason for i in witness(path).issues} == {"unsupported", "identity", "path"}
    d["lockfileVersion"] = 1
    path.write_bytes(encode(d))
    with pytest.raises(ValueError):
        witness(path)
    with pytest.raises(ValueError):
        integrity("sha512-AA==")
    assert integrity("sha1-AA==") is None


@pytest.mark.parametrize(
    "value", [b'{"scope":"runtime","scope":"all"}', b"[]", b'{"x":NaN}', b'{"x":1']
)
def test_reject_documents(value: bytes, tmp_path: Path) -> None:
    path = tmp_path / "input"
    path.write_bytes(value)
    with pytest.raises(ValueError):
        read(path)


def test_bounded_projection() -> None:
    data = CASES[0]["record"]
    raw = dict(data, after=dict(data["after"]))
    full = raw["after"]["full"]
    raw["after"]["full"] = dict(full, items=full["items"][:1] * 5001)
    with pytest.raises(ValidationError):
        Packet.model_validate(raw)


def test_measured_outcomes() -> None:
    run = comparable(Path("reports/benchmark.json"))
    assert run == comparable(Path("reports/repeat.json"))
    for scope in ("all", "runtime"):
        metric = run["totals"][scope]
        assert metric["bridge"]["fp"] < metric["diagonal"]["fp"]
        assert metric["bridge"]["fn"] <= metric["diagonal"]["fn"]
        assert metric["bridge"] == metric["full_twice"]
        assert metric["target_check"]["fn"] == 0
    assert all(
        r["decision"] == "hold"
        for r in run["rows"]
        if r["bridge"]["fp"] or r["unresolved"] or r["missing_after"]
    )
