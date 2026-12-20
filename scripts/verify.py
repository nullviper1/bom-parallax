"""Verify v1 schema compatibility and reproducible, non-timing outcomes."""

import json
import re
import sys
import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory

import jsonschema
from pydantic import ValidationError

from parallax.adapters import collect, inventory
from parallax.commands import export
from parallax.contracts import Json, Packet, read, sha
from parallax.engine import inspect


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def classify(data: Json) -> list[str]:
    try:
        return list(inspect(Packet.model_validate(data))["rules"])
    except ValidationError:
        return ["invalid"]


def comparable(path: Path) -> Json:
    value = read(path)
    for k in ("os", "python"):
        del value[k]
    timing = value.pop("timing")
    require(timing["samples"] == 60 and 0 < timing["p50_ms"] <= timing["p95_ms"], "timing")
    return value


def example() -> Json:
    root = Path("fixtures")
    p = collect("staff", root / "before", root / "after", "runtime", True)
    target = inventory(root / "after/incomplete.json", False)
    after = p.after.model_copy(update={"target": target})
    return inspect(p.model_copy(update={"after": after}))


def main() -> None:
    meta = tomllib.loads(Path("pyproject.toml").read_text())
    pkg = meta["project"]
    build = meta["build-system"]["requires"]
    require(build == Path("requirements-build.in").read_text().splitlines(), "build input")
    for suffix, expected in [
        ("", pkg["dependencies"]),
        ("-dev", pkg["dependencies"] + build + pkg["optional-dependencies"]["dev"]),
        ("-build", build),
    ]:
        file = "requirements" + suffix + ".txt"
        pins = set(re.findall(r"^([a-zA-Z0-9_.-]+==[^\s]+)", Path(file).read_text(), re.M))
        require(set(expected) <= pins, file)
    for name in ("Dockerfile", "docker-compose.yml", ".github/workflows/ci.yml"):
        require(
            pkg["name"] + ("==" if name == "Dockerfile" else ":") + pkg["version"]
            in Path(name).read_text(),
            name,
        )
    schema = read(Path("docs/packet-v1.schema.json"))
    require(schema == Packet.model_json_schema(), "v1 schema changes require review")
    jsonschema.Draft202012Validator.check_schema(schema)
    cases = json.loads(Path("fixtures/benchmark_data.json").read_bytes())
    require(len(cases) == len({c["case"] for c in cases}) == 20, "regression count")
    for case in cases:
        require(classify(case["record"]) == case["expected"], case["case"])
    original = comparable(Path("reports/benchmark.json"))
    require(
        original["manifest_sha256"] == sha(Path("fixtures/sources.json").read_bytes()),
        "input drift",
    )
    for extra in ["reports/repeat.json", *sys.argv[1:]]:
        require(original == comparable(Path(extra)), "replay changed in " + extra)
    with TemporaryDirectory() as d:
        folder = Path(d) / "out"
        export(example(), folder)
        for fmt, filename in [
            ("json", "report.json"),
            ("html", "review.html"),
            ("sarif", "review.sarif"),
        ]:
            require(
                (folder / filename).read_bytes() == Path("reports/example." + fmt).read_bytes(),
                filename,
            )
    print(
        "Checked dependency pins, v1 schema, 20 regressions, reference reports and two profile comparisons."
    )


if __name__ == "__main__":
    main()
