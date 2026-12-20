"""Disposable signed handover across a real Compose restart. No external writes."""

import argparse
import os
import secrets
import subprocess  # nosec B404
import tempfile
from pathlib import Path
from typing import Any

from parallax.adapters import collect
from parallax.commands import confirm, measured
from parallax.contracts import Json, digest
from parallax.proofs import verify_delivery
from parallax.service import Identity, client, generate


def compose(*args: str) -> str:
    command = ["docker", "compose", *args]
    return subprocess.check_output(command, text=True, timeout=180).strip()  # nosec B603


def check(ok: bool) -> None:
    if not ok:
        raise RuntimeError("unexpected live decision")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", type=Path)
    args = parser.parse_args()
    if not os.environ.get("COMPOSE_PROJECT_NAME", "").startswith("parallax-check-"):
        raise SystemExit("Use an isolated parallax-check- project")
    before = Path("fixtures/before")
    after = Path("fixtures/after")
    if args.corpus:
        before = args.corpus / "node-glob_v10.4.5"
        after = args.corpus / "node-glob_v11.0.3"
    product = "build"
    packet = collect(product, before, after, "all", True)

    def local(op: str, *args: str) -> str:
        return compose("exec", "-T", "api", "bom-parallax", op, "/state/app.db", *args)

    generation = local("info")
    pin = local("pin")
    tenant = "test-" + secrets.token_hex(5)
    port = int(os.environ.get("APP_PORT", "8794"))
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)

        def call(who: str, op: str, **data: Any) -> Json:
            return client(
                port, Identity(tenant=tenant, actor=who), root / who, generation, op, data
            )

        for role in ("admin", "producer", "reviewer", "publisher", "reader"):
            local("enroll", tenant, role, role, product, generate(root / role))
        if args.corpus:
            short = collect(product, before, after, "runtime", True)
        else:
            short = packet.model_copy(update={"complete": False})
        check(
            call("producer", "submit", packet=short.model_dump(), parent=None)["decision"] == "hold"
        )
        pending = call("producer", "submit", packet=packet.model_dump(), parent=None)
        check(pending["decision"] == "pending")
        ref = pending["reference"]
        review = call("reviewer", "review", reference=ref)
        independent = collect(product, before, after, "all", True)
        approval = call("reviewer", "approve", **confirm(independent, review).model_dump())
        check(approval["decision"] == "approved")
        compose("up", "-d", "--force-recreate", "--no-build", "--wait", "--wait-timeout", "120")
        observed = measured(after / "cyclonedx.json", after / "package-lock.json").model_dump()

        def deliver(values: Json) -> Json:
            return call(
                "publisher",
                "publish",
                reference=ref,
                acceptance=approval["acceptance"],
                observed=values,
            )

        check(deliver(dict(observed, file=digest("different")))["reason"] == "readback_mismatch")
        receipt = deliver(observed)
        check(receipt["decision"] == "published" and deliver(observed)["decision"] == "hold")
        head = call("reader", "head")["head"]
        check(verify_delivery(receipt, pin, ref, head)["readback"] == observed)
        check(call("admin", "revoke", actor="reviewer")["decision"] == "revoked")
        check(bool(call("admin", "audit")["events"]))
        backup = "/state/" + tenant + ".backup"
        recovered = "/state/" + tenant + ".recovered"
        local("backup", backup)
        check(
            compose("exec", "-T", "api", "bom-parallax", "restore", recovered, backup) != generation
        )
        check(compose("exec", "-T", "api", "bom-parallax", "pin", recovered) != pin)
        print(
            "Verified hold, three roles, restart, wrong readback, delivery, replay, receipt, revocation, audit and restore."
        )
        print(
            "Membership patch",
            len(receipt["patch"]["add"]),
            "added",
            len(receipt["patch"]["remove"]),
            "removed",
        )


if __name__ == "__main__":
    main()
