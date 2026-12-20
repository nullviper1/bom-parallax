"""Local source projection, independent review and delivery readback."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from .adapters import collect, inventory, witness
from .contracts import Inventory, Item, Json, Packet, digest, read
from .domain import Approval, Proposal, Publish, Readback
from .engine import RULES, inspect, observe
from .migrations import upgrade
from .proofs import verify_delivery
from .report import dump, render, sarif


def configure(commands: argparse._SubParsersAction[Any]) -> None:
    commands.add_parser("schema")
    p = commands.add_parser("upgrade")
    p.add_argument("db", type=Path)
    p.add_argument("backup", type=Path)
    p = commands.add_parser("collect")
    p.add_argument("product")
    p.add_argument("before", type=Path)
    p.add_argument("after", type=Path)
    p.add_argument("--scope", choices=("all", "runtime"), required=True)
    p.add_argument("--complete", action="store_true")
    for command in ("check", "proposal", "approval"):
        p = commands.add_parser(command)
        p.add_argument("packet", type=Path)
        if command == "check":
            p.add_argument("--out", required=True, type=Path)
        elif command == "approval":
            p.add_argument("review", type=Path)
        else:
            p.add_argument("head", type=Path)
    for command in ("delivery", "verify"):
        p = commands.add_parser(command)
        p.add_argument("bundle", type=Path)
        p.add_argument("target", type=Path)
        p.add_argument("lock", type=Path)
        if command == "verify":
            p.add_argument("pin")
            p.add_argument("reference")
            p.add_argument("head")


def export(result: Json, folder: Path) -> None:
    folder.mkdir(parents=True, mode=0o700, exist_ok=False)
    page = render(result, RULES)
    files = {
        "report.json": dump(result),
        "review.html": page,
        "review.sarif": dump(sarif("bom-parallax", [result], RULES)),
    }
    for filename, content in files.items():
        (folder / filename).write_bytes((content + "\n").encode())


def confirm(packet: Packet, review: Json) -> Approval:
    result = inspect(packet)
    if (
        result["decision"] != "review"
        or review["state"] != "pending"
        or review["report"] != digest(result)
        or review["result"] != result
        or review["packet"] != packet.model_dump()
    ):
        raise ValueError("independent review disagrees")
    return Approval(
        reference=review["reference"], report=digest(result), patch=result["patch_digest"]
    )


def measured(target: Path, lock: Path) -> Readback:
    actual = inventory(target, False)
    source = witness(lock)
    if actual.issues or source.issues or actual.subject != source.subject:
        raise ValueError("unresolved readback")
    return Readback(
        file=actual.file,
        subject=actual.subject,
        lock=source.file,
        projection=digest(actual.model_dump()),
    )


def execute(args: argparse.Namespace) -> None:
    match args.op:
        case "schema":
            print(dump(Packet.model_json_schema()))
        case "upgrade":
            print(upgrade(args.db, args.backup))
        case "collect":
            print(
                dump(
                    collect(
                        args.product, args.before, args.after, args.scope, args.complete
                    ).model_dump()
                )
            )
        case "check" | "approval" | "proposal":
            packet = Packet.model_validate(read(args.packet))
            if args.op == "check":
                result = inspect(packet)
                export(result, args.out)
                print(
                    dump(
                        {
                            k: result[k]
                            for k in ("decision", "reference", "risk", "rules", "patch_digest")
                        }
                    )
                )
                if result["decision"] == "hold":
                    raise SystemExit(1)
            elif args.op == "approval":
                print(dump(confirm(packet, read(args.review)).model_dump()))
            else:
                head = read(args.head)
                if head["frozen"] or head["decision"] != "ok":
                    raise ValueError("check baseline")
                print(dump(Proposal(packet=packet, parent=head["head"]).model_dump()))
        case "verify" | "delivery":
            value = read(args.bundle)
            observation = measured(args.target, args.lock)
            if args.op == "delivery":
                if (
                    value["approval"]["body"]["readback"] != observation.model_dump()
                    or digest(value["approval"]) != value["acceptance"]
                ):
                    raise ValueError("readback mismatch")
                print(
                    dump(
                        Publish(
                            reference=value["reference"],
                            acceptance=value["acceptance"],
                            observed=observation,
                        ).model_dump()
                    )
                )
            else:
                body = verify_delivery(value, args.pin, args.reference, args.head)
                if body["readback"] != observation.model_dump():
                    raise ValueError("file mismatch")
                print(dump(dict(verified=True, head=args.head, subject=observation.subject)))
        case _:
            raise ValueError("unknown operation")


def demo() -> None:
    def view(*names: str) -> Inventory:
        return Inventory(
            subject="pkg:npm/demo@1",
            file=digest(names),
            format="SPDX-2.3",
            issues=[],
            items=[Item(purl="pkg:npm/" + n, fingerprint=None) for n in names],
        )

    old = view("parser@1.0.0", "fixture-kit@2.0.0")
    new = view("parser@1.1.0", "fixture-kit@2.0.0")
    result = observe(old, view("parser@1.0.0"), new, view("parser@1.1.0"))
    print(
        dump(
            dict(
                mixed_removals=result["diagonal"]["remove"],
                release_removals=result["release"]["remove"],
                scope_only=[
                    d["purl"]
                    for d in result["explanations"]
                    if d["cause"] == "persistent_profile_difference"
                ],
            )
        )
    )
