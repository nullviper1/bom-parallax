"""Release membership and inventory delivery are distinct questions."""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from math import ceil
from pathlib import Path

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from parallax.adapters import collect
from parallax.contracts import Json, Scope, sha
from parallax.engine import inspect, keys
from parallax.report import dump
from scripts.corpus import MANIFEST, prepare

type Events = set[tuple[str, str]]


def oracle(folder: Path) -> tuple[set[str], set[str], int]:
    # Independent reference. No call to a projection parser or a report method.
    data = json.loads((folder / "package-lock.json").read_bytes())
    all_names = set()
    prod = set()
    for path, fields in data["packages"].items():
        if path == "":
            continue
        name = fields.get("name") or path.split("node_modules/")[-1]
        key = "pkg:npm/" + name.replace("@", "%40") + "@" + fields["version"]
        all_names.add(key)
        if not fields.get("dev", False):
            prod.add(key)
    return all_names, prod, len(data["packages"]) - 1


def events(before: set[str], after: set[str]) -> Events:
    return {("add" if k in after else "remove", k) for k in before ^ after}


def flatten(delta: Json) -> Events:
    return {(mode, v) for mode, names in delta.items() for v in names}


def scores(tp: int, fp: int, fn: int) -> Json:
    def ratio(n: int, d: int) -> float | None:
        return round(n / d, 6) if d else None

    return dict(
        tp=tp,
        fp=fp,
        fn=fn,
        precision=ratio(tp, tp + fp),
        recall=ratio(tp, tp + fn),
        f1=ratio(2 * tp, 2 * tp + fp + fn),
    )


def confusion(truth: Events, pred: Events) -> Json:
    return scores(len(pred & truth), len(pred - truth), len(truth - pred))


def point(
    product: str, left: Path, right: Path, scope: Scope, repetitions: int
) -> tuple[Json, list[float]]:
    before, prod0, paths0 = oracle(left)
    after, prod1, paths1 = oracle(right)
    truth = events(before, after)
    packet = collect(product, left, right, scope, True)
    # One warm-up. The full policy including digest and witness checks is timed.
    result = inspect(packet)
    times = []
    for _ in range(repetitions):
        start = time.perf_counter_ns()
        replay = inspect(packet)
        times.append((time.perf_counter_ns() - start) / 1e6)
        if replay != result:
            raise ValueError("unstable result")
    observation = result["observation"]
    a, b = packet.before, packet.after
    controls = events(keys(a.full), keys(b.full))
    baseline = events(keys(a.full), keys(b.target))
    estimate = flatten(observation["release"])
    if baseline != flatten(observation["diagonal"]):
        raise ValueError("baseline disagreement")
    expr0, expr1 = (prod0, prod1) if scope == "runtime" else (before, after)
    actual0, actual1 = keys(a.target), keys(b.target)
    gap0 = events(actual0, expr0)
    gap1 = events(actual1, expr1)
    flagged = flatten(result["gaps"]["after.target"])
    ignored = sum(
        len(src.issues) for build in (a, b) for src in (build.lock, build.target, build.full)
    )
    if (gap0 or gap1 or ignored or truth != estimate) and result["decision"] != "hold":
        raise ValueError("inconsistent review")
    return dict(
        product=product,
        profile=scope,
        lock_paths=paths0 + paths1,
        observations=len(before) + len(after),
        distinct_per_pair=len(before | after),
        expected_changes=len(truth),
        diagonal=confusion(truth, baseline),
        full_twice=confusion(truth, controls),
        bridge=confusion(truth, estimate),
        target_check=confusion(gap1, flagged),
        missing_before=len(expr0 - actual0),
        missing_after=len(expr1 - actual1),
        extra_after=len(actual1 - expr1),
        target_expected_after=len(expr1),
        target_delivered_after=len(actual1),
        unresolved=ignored,
        rules=result["rules"],
        decision=result["decision"],
    ), times


def aggregate(rows: list[Json]) -> Json:
    result: Json = dict(pairs=len(rows), held=sum(r["decision"] == "hold" for r in rows))
    for name in (
        "lock_paths",
        "observations",
        "distinct_per_pair",
        "expected_changes",
        "missing_before",
        "missing_after",
        "extra_after",
        "target_expected_after",
        "target_delivered_after",
        "unresolved",
    ):
        result[name] = sum(r[name] for r in rows)
    for method in ("diagonal", "full_twice", "bridge", "target_check"):
        result[method] = scores(*(sum(r[method][key] for r in rows) for key in ("tp", "fp", "fn")))
    return result


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("root", type=Path)
    p.add_argument("--fetch", action="store_true")
    p.add_argument("--generate", action="store_true")
    p.add_argument("--npm-cli", type=Path)
    p.add_argument("--out", type=Path, default=Path("measured.json"))
    args = p.parse_args()
    rows = []
    times = []
    profiles: list[Scope] = ["runtime", "all"]
    for name, left, right in prepare(args.root, args.fetch, args.generate, args.npm_cli):
        for scope in profiles:
            row, duration = point(name, left, right, scope, 5)
            rows.append(row)
            times.extend(duration)
    report = dict(
        schema_version="1",
        manifest_sha256=sha(MANIFEST.read_bytes()),
        python=platform.python_version(),
        os=platform.system(),
        rows=rows,
        totals={s: aggregate([r for r in rows if r["profile"] == s]) for s in profiles},
        timing=dict(
            samples=len(times),
            p50_ms=round(statistics.median(times), 4),
            p95_ms=round(sorted(times)[ceil(0.95 * len(times)) - 1], 4),
        ),
    )
    args.out.write_bytes((dump(report) + "\n").encode())
    print(dump({"counts": report["totals"], "timing": report["timing"]}))


if __name__ == "__main__":
    main()
