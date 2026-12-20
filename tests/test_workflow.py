"""Signed, role-separated publication with conflicts, rollback and external evidence."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from copy import deepcopy
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from parallax.adapters import collect
from parallax.commands import confirm, measured
from parallax.contracts import Json, Packet, digest, encode
from parallax.engine import readback
from parallax.proofs import verify_delivery
from parallax.service import Service, make_app, open_db, provision
from tests import test_service
from tests.test_service import Session

session = test_service.session
B = Path("fixtures/before")
A = Path("fixtures/after")


@pytest.fixture
def s(session: Session) -> Session:
    for name in ("producer", "publisher", "reviewer", "reader"):
        session.enroll(name, name)
    return session


@pytest.fixture
def packet() -> Packet:
    return collect("staff", B, A, "runtime", True)


def command(
    s: Session, who: str, op: str, payload: Json | None = None, expected: int = 200
) -> Json:
    return s.post("call", s.authorize(op, payload or {}, actor=who), expected)


def submit(s: Session, packet: Packet, parent: str | None = None) -> Json:
    return command(s, "producer", "submit", dict(packet=packet.model_dump(), parent=parent))


def approved(s: Session, p: Packet, parent: str | None = None) -> Json:
    pending = submit(s, p, parent)
    assert pending["decision"] == "pending"
    ref = pending["reference"]
    review = command(s, "reviewer", "review", {"reference": ref})
    proof = confirm(p, review)
    answer = command(s, "reviewer", "approve", proof.model_dump())
    assert answer["decision"] == "approved"
    return dict(reference=ref, acceptance=answer["acceptance"], observed=readback(p))


def publish(s: Session, req: Json) -> Json:
    return command(s, "publisher", "publish", req)


def test_complete(s: Session, packet: Packet) -> None:
    assert command(s, "reader", "head")["head"] is None
    request = approved(s, packet)
    assert (
        request["observed"]
        == measured(A / "cyclonedx-prod.json", A / "package-lock.json").model_dump()
    )
    response = publish(s, request)
    assert response["decision"] == "published"
    pin = s.store.signer.public_key().public_bytes_raw().hex()
    head = command(s, "reader", "head")["head"]
    reference = request["reference"]
    proof = command(s, "reviewer", "evidence", dict(reference=reference))
    assert verify_delivery(proof, pin, reference, head)["patch"] == digest(response["patch"])
    assert command(s, "reader", "status", dict(reference=reference))["state"] == "published"
    assert publish(s, request)["decision"] == "hold"
    assert submit(s, packet)["reason"] == "baseline_moved"
    assert submit(s, packet, head)["reason"] == "baseline_moved"
    for name in ("receipt", "approval", "patch"):
        tamper = deepcopy(proof)
        if name == "patch":
            tamper[name]["add"].clear()
        else:
            tamper[name]["body"]["reviewer"] = "other"
        with pytest.raises(ValueError):
            verify_delivery(tamper, pin, reference, head)
    for args in [
        (pin, reference, digest("old")),
        (pin, digest("wrong"), head),
        ("0" * 64, reference, head),
    ]:
        with pytest.raises(ValueError):
            verify_delivery(proof, *args)


def test_baseline_successor(s: Session, packet: Packet) -> None:
    first = publish(s, approved(s, packet))
    reversed_packet = packet.model_copy(update={"before": packet.after, "after": packet.before})
    assert submit(s, reversed_packet, first["head"])["reason"] == "already_delivered"
    raw = packet.model_dump()
    raw["before"] = packet.after.model_dump()
    for field in ("target", "full", "lock"):
        raw["after"][field].update(subject="pkg:npm/studio@1.2.0", file=digest(["next", field]))
    later = Packet.model_validate(raw)
    result = publish(s, approved(s, later, first["head"]))
    assert result["receipt"]["body"]["parent"] == first["head"]
    assert result["head"] != first["head"] and command(s, "reader", "metrics")["counts"] == {
        "published": 2
    }


@pytest.mark.parametrize("field", ["lock", "file", "subject", "projection", "acceptance"])
def test_changed_delivery(s: Session, packet: Packet, field: str) -> None:
    request = approved(s, packet)
    wrong = deepcopy(request)
    if field == "acceptance":
        wrong[field] = digest("other")
    else:
        wrong["observed"][field] = "pkg:npm/studio@9" if field == "subject" else digest("other")
    assert publish(s, wrong)["decision"] == "hold"
    assert command(s, "reader", "head")["head"] is None
    assert publish(s, request)["decision"] == "published"


@pytest.mark.parametrize("actor", ["producer", "reviewer", "publisher"])
def test_revocation(s: Session, packet: Packet, actor: str) -> None:
    request = approved(s, packet)
    ticket = s.authorize("publish", request, actor="publisher")
    assert command(s, "ops", "revoke", dict(actor=actor))["decision"] == "revoked"
    result = s.post("call", ticket, 403 if actor == "publisher" else 200)
    assert result["decision"] in {"refused", "hold"}
    s.post("call", ticket, 403)
    assert command(s, "reader", "head")["head"] is None


def test_approval_digest_and_boundary(s: Session, packet: Packet) -> None:
    ref = submit(s, packet)["reference"]
    review = command(s, "reviewer", "review", dict(reference=ref))
    with pytest.raises(ValueError):
        confirm(packet.model_copy(update={"complete": False}), review)
    req = confirm(packet, review).model_dump()
    for field in ("patch", "report"):
        assert (
            command(s, "reviewer", "approve", {**req, field: digest("wrong")})["reason"]
            == "review_mismatch"
        )
    s.clock.now += 3599
    assert command(s, "reviewer", "approve", req)["decision"] == "approved"
    s.clock.now += 1
    assert command(s, "reader", "status", dict(reference=ref))["state"] == "expired"
    assert command(s, "reader", "metrics")["expired"] == 1


@pytest.mark.parametrize("delay,allowed", [(899, True), (900, False)])
def test_approval_expires(s: Session, packet: Packet, delay: int, allowed: bool) -> None:
    request = approved(s, packet)
    s.clock.now += delay
    assert (publish(s, request)["decision"] == "published") == allowed
    assert command(s, "reader", "metrics")["expired"] == int(not allowed)


@pytest.mark.parametrize(
    "op,actor", [("withdraw", "producer"), ("withdraw", "ops"), ("reject", "reviewer")]
)
def test_cancel(s: Session, packet: Packet, op: str, actor: str) -> None:
    request = approved(s, packet)
    assert command(s, actor, op, dict(reference=request["reference"]))["decision"] in {
        "rejected",
        "withdrawn",
    }
    assert publish(s, request)["decision"] == "hold"


def test_race(s: Session, packet: Packet) -> None:
    first = approved(s, packet)
    s.clock.now += 1
    second = approved(s, collect("staff", B, A, "all", True))
    tokens = [s.authorize("publish", p, actor="publisher") for p in (first, second) * 2]
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda token: s.post("call", token), tokens))
    assert sorted(r.get("reason", r["decision"]) for r in results) == [
        "baseline_moved",
        "baseline_moved",
        "published",
        "request_not_live",
    ]
    assert command(s, "reader", "metrics")["counts"]["published"] == 1


def test_boundaries(s: Session, packet: Packet) -> None:
    invalid = command(s, "producer", "submit", dict(packet={}, parent=None))
    assert invalid["decision"] == "invalid" and invalid["risk"] == 80
    assert submit(s, packet.model_copy(update={"complete": False}))["rules"] == ["R5"]
    command(
        s,
        "producer",
        "submit",
        dict(packet=packet.model_copy(update={"product": "other"}).model_dump(), parent=None),
        403,
    )
    pending = submit(s, packet)
    assert submit(s, packet)["reason"] == "already_submitted"
    ptr = dict(reference=pending["reference"])
    for actor, op in (
        ("producer", "approve"),
        ("reader", "review"),
        ("publisher", "approve"),
        ("ops", "publish"),
    ):
        command(s, actor, op, ptr, 403)
    s.enroll("other", "reader", "south")
    s.post("call", s.authorize("status", ptr, actor="other", tenant="south"), 403)
    assert command(s, "reviewer", "evidence", ptr)["reason"] == "not_published"
    with closing(open_db(s.store.path)) as db:
        db.execute(
            "UPDATE requests SET packet=?",
            (encode(packet.model_copy(update={"complete": False}).model_dump()),),
        )
    assert command(s, "reviewer", "review", ptr)["reason"] == "projection_or_policy_changed"


def test_restore_requires_prior_head(s: Session, packet: Packet) -> None:
    first = approved(s, packet)
    s.clock.now += 1
    second = approved(s, packet)
    committed = publish(s, first)
    backup = s.root / "snapshot"
    backup.touch()
    with closing(open_db(s.store.path)) as db, closing(open_db(backup)) as copy:
        db.backup(copy)
    path = s.root / "new"
    assert provision(path, backup) != s.store.generation
    store = Service(path, s.clock)
    with TestClient(make_app(store)) as api:
        restored = Session(api, s.clock, store, s.root)
        restored.enroll("fresh")
        restored.enroll("replacement", "producer")
        head = command(restored, "fresh", "head")
        assert head["frozen"] and head["head"] == committed["head"]
        assert (
            command(restored, "fresh", "status", dict(reference=second["reference"]))["state"]
            == "archived"
        )
        assert (
            command(restored, "replacement", "submit")["reason"]
            == "restore_requires_reconciliation"
        )
        proof = dict(head=digest("wrong"), evidence=digest("reviewed externally"))
        assert command(restored, "fresh", "recover", proof)["decision"] == "hold"
        proof["head"] = committed["head"]
        assert command(restored, "fresh", "recover", proof)["decision"] == "recovered"
        assert not command(restored, "fresh", "head")["frozen"]
        prior = command(restored, "fresh", "evidence", dict(reference=first["reference"]))
        assert (
            verify_delivery(
                prior,
                s.store.signer.public_key().public_bytes_raw().hex(),
                first["reference"],
                proof["head"],
            )["creator"]
            == "producer"
        )


def test_cli_review_to_delivery(
    s: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import json
    import sys

    from parallax.cli import main

    def run(*args: str, code: int = 0) -> Json:
        monkeypatch.setattr(sys, "argv", ["bom-parallax", *args])
        if code:
            with pytest.raises(SystemExit) as error:
                main()
            assert error.value.code == code
        else:
            main()
        result = capsys.readouterr()
        if code == 2:
            assert "Operation failed" in result.err
            return {}
        return dict(json.loads(result.out))

    def save(name: str, value: Json) -> str:
        file = tmp_path / name
        file.write_bytes(encode(value))
        return str(file)

    assert run("schema")["title"] == "Packet"
    assert run("demo")["scope_only"] == ["pkg:npm/fixture-kit@2.0.0"]
    args = ["collect", "staff", str(B), str(A), "--scope", "runtime"]
    held = save("held", run(*args))
    assert run("check", held, "--out", str(tmp_path / "review-hold"), code=1)["rules"] == ["R5"]
    packet = save("packet", run(*args, "--complete"))
    assert run("check", packet, "--out", str(tmp_path / "review"))["decision"] == "review"
    head = save("checkpoint", command(s, "reader", "head"))
    ref = command(s, "producer", "submit", run("proposal", packet, head))["reference"]
    result = save("report", command(s, "reviewer", "review", dict(reference=ref)))
    acceptance = save(
        "accepted", command(s, "reviewer", "approve", run("approval", packet, result))
    )
    target = str(A / "cyclonedx-prod.json")
    lock = str(A / "package-lock.json")
    run("delivery", acceptance, str(A / "incomplete.json"), lock, code=2)
    bundle = save("verified", publish(s, run("delivery", acceptance, target, lock)))
    pin = s.store.signer.public_key().public_bytes_raw().hex()
    head = command(s, "reader", "head")["head"]
    assert run("verify", bundle, target, lock, pin, ref, head)["verified"]
    run("verify", bundle, target, lock, pin, ref, digest("untrusted"), code=2)
    run("verify", bundle, str(A / "incomplete.json"), lock, pin, ref, head, code=2)
