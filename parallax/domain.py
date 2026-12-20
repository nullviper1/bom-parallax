"""Maker, checker and publisher. Each state transition shares the ticket transaction."""

from __future__ import annotations

import json
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .contracts import Coordinate, Digest, Json, Model, Packet, digest, encode
from .engine import inspect, readback, summary
from .proofs import sign, verify, verify_delivery

ROLES = {"producer", "reviewer", "publisher", "admin", "reader"}
RIGHTS = {
    "submit": {"producer"},
    "approve": {"reviewer"},
    "reject": {"reviewer"},
    "publish": {"publisher"},
    "withdraw": {"admin", "producer"},
    "recover": {"admin"},
    "head": ROLES,
    "metrics": ROLES,
    "review": ROLES - {"reader"},
    "evidence": ROLES - {"reader"},
    "status": ROLES,
}
TTL = 3600


class Proposal(Model):
    packet: Packet
    parent: Digest | None


class Pointer(Model):
    reference: Digest


class Approval(Pointer):
    report: Digest
    patch: Digest


class Readback(Model):
    file: Digest
    subject: Coordinate
    lock: Digest
    projection: Digest


class Publish(Pointer):
    acceptance: Digest
    observed: Readback


class Recovery(Model):
    head: Digest
    evidence: Digest


def reset_after_restore(db: sqlite3.Connection) -> None:
    db.execute("INSERT OR REPLACE INTO recovery SELECT tenant,product,1,NULL FROM baselines")
    db.execute("UPDATE requests SET state='archived' WHERE state IN ('pending','approved')")


def hold(reason: str, rule: str = "R4", reference: str = "") -> Json:
    return {**summary({rule}), "reason": reason, "reference": reference}


def dispatch(
    db: sqlite3.Connection,
    user: sqlite3.Row,
    op: str,
    data: Json,
    now: int,
    key: Ed25519PrivateKey,
    generation: str,
) -> Json:
    if user["role"] not in RIGHTS.get(op, set()):
        return {"decision": "refused"}
    who = user["actor"]
    tenant, product = scope = user["tenant"], user["audience"]

    def active(actor: str, role: str) -> bool:
        return bool(
            db.execute(
                "SELECT 1 FROM identities WHERE tenant=? AND audience=? AND actor=? AND role=? AND active=1",
                (*scope, actor, role),
            ).fetchone()
        )

    current = db.execute("SELECT * FROM baselines WHERE tenant=? AND product=?", scope).fetchone()
    head = current["head"] if current else None
    frozen = bool(
        db.execute(
            "SELECT 1 FROM recovery WHERE tenant=? AND product=? AND frozen=1", scope
        ).fetchone()
    )
    if op == "recover":
        recovery = Recovery.model_validate(data)
        if not frozen or head != recovery.head:
            return hold("check_external_head")
        db.execute(
            "UPDATE recovery SET frozen=0,evidence=? WHERE tenant=? AND product=?",
            (recovery.evidence, *scope),
        )
        return dict(decision="recovered", reference=recovery.evidence)
    if op in ("head", "metrics"):
        Model.model_validate(data)
        if op == "head":
            return dict(decision="ok", head=head, frozen=frozen)
        counts = {
            r[0]: r[1]
            for r in db.execute(
                "SELECT state,count(*) FROM requests WHERE tenant=? AND product=? GROUP BY state",
                scope,
            )
        }
        expired = db.execute(
            """SELECT count(*) FROM requests WHERE tenant=? AND product=? AND
               ((state='pending' AND opened<=?) OR
                (state='approved' AND json_extract(CAST(approval AS TEXT),'$.body.expires')<=?))""",
            (*scope, now - TTL, now),
        ).fetchone()[0]
        return dict(decision="ok", counts=counts, expired=expired, frozen=frozen)
    if frozen and op not in ("status", "evidence", "review"):
        return hold("restore_requires_reconciliation")
    if op == "submit":
        req = Proposal.model_validate(data)
        packet = req.packet
        if packet.product != product:
            return {"decision": "refused"}
        if req.parent != head or (current and current["build"] != packet.before.identity()):
            return hold("baseline_moved")
        if db.execute(
            "SELECT 1 FROM promoted WHERE tenant=? AND product=? AND build=?",
            (*scope, packet.after.identity()),
        ).fetchone():
            return hold("already_delivered")
        result = inspect(packet)
        if result["decision"] == "hold":
            return result
        report = digest(result)
        ref = digest([generation, *scope, who, now, head, packet.pin(), report])
        if not db.execute(
            """INSERT OR IGNORE INTO requests(tenant,product,reference,generation,creator,packet,report_hash,parent,opened,state) VALUES(?,?,?,?,?,?,?,?,?,'pending')""",
            (*scope, ref, generation, who, encode(packet.model_dump()), report, head, now),
        ).rowcount:
            return hold("already_submitted", reference=ref)
        return dict(decision="pending", reference=ref, report=report, expires=now + TTL)
    request: Pointer
    if op == "publish":
        request = Publish.model_validate(data)
    elif op == "approve":
        request = Approval.model_validate(data)
    else:
        request = Pointer.model_validate(data)
    ref = request.reference
    ident = (*scope, ref)
    row = db.execute(
        "SELECT * FROM requests WHERE tenant=? AND product=? AND reference=?", ident
    ).fetchone()
    if not row:
        return {"decision": "refused"}
    state = row["state"]
    expires = row["opened"] + TTL
    if state == "approved":
        expires = min(expires, json.loads(row["approval"])["body"]["expires"])
    if state in ("pending", "approved") and now >= expires:
        state = "expired"
    if op == "status":
        return dict(decision="ok", reference=ref, state=state, expires=expires)
    packet = Packet.model_validate_json(row["packet"])
    result = inspect(packet)
    report = digest(result)
    owner = row["creator"]
    if (
        result["decision"] != "review"
        or report != row["report_hash"]
        or ref
        != digest(
            [row["generation"], *scope, owner, row["opened"], row["parent"], packet.pin(), report]
        )
    ):
        return hold("projection_or_policy_changed", "R5", ref)
    approval = json.loads(row["approval"]) if row["approval"] else None
    if op == "review":
        return dict(
            decision="ok",
            reference=ref,
            creator=owner,
            parent=row["parent"],
            state=state,
            approval=approval,
            packet=packet.model_dump(),
            result=result,
            report=report,
        )
    if op == "evidence":
        if state != "published":
            return hold("not_published", reference=ref)
        receipt = json.loads(row["receipt"])
        return dict(
            decision="ok",
            reference=ref,
            approval=approval,
            patch=result["patch"],
            receipt=receipt,
            head=digest(receipt),
        )
    if state not in ("pending", "approved") or row["generation"] != generation:
        return hold("request_not_live", reference=ref)
    if op in ("reject", "withdraw"):
        if op == "withdraw" and who != owner and user["role"] != "admin":
            return {"decision": "refused"}
        final = "rejected" if op == "reject" else "withdrawn"
        db.execute(
            "UPDATE requests SET state=? WHERE tenant=? AND product=? AND reference=?",
            (final, *ident),
        )
        return dict(decision=final, reference=ref)
    if head != row["parent"] or (current and current["build"] != packet.before.identity()):
        return hold("baseline_moved", reference=ref)
    if not active(owner, "producer"):
        return hold("producer_revoked", "R5", ref)

    def body(reviewer: str) -> Json:
        return dict(
            schema_version="1",
            tenant=tenant,
            product=product,
            generation=generation,
            reference=ref,
            creator=owner,
            reviewer=reviewer,
            parent=head,
            packet=packet.pin(),
            patch=result["patch_digest"],
            readback=readback(packet),
        )

    if isinstance(request, Approval):
        if (
            state != "pending"
            or who == owner
            or request.report != report
            or request.patch != result["patch_digest"]
        ):
            return hold("review_mismatch", reference=ref)
        approval = sign(
            key,
            dict(**body(who), kind="approval", at=now, expires=min(row["opened"] + TTL, now + 900)),
        )
        db.execute(
            "UPDATE requests SET state='approved',approval=? WHERE tenant=? AND product=? AND reference=?",
            (encode(approval), *ident),
        )
        return dict(
            decision="approved", reference=ref, approval=approval, acceptance=digest(approval)
        )
    if (
        not isinstance(request, Publish)
        or state != "approved"
        or not approval
        or request.acceptance != digest(approval)
    ):
        return hold("approval_required", reference=ref)
    pin = key.public_key().public_bytes_raw().hex()
    authorized = verify(approval, pin, "approval", ref)
    reviewer = authorized["reviewer"]
    expected = body(reviewer)
    if not active(reviewer, "reviewer") or len({who, owner, reviewer}) < 3:
        return hold("authority_unavailable", "R5", ref)
    if not authorized["at"] <= now < authorized["expires"] or any(
        authorized[k] != v for k, v in expected.items()
    ):
        return hold("expired_or_changed", reference=ref)
    if request.observed.model_dump() != expected["readback"]:
        return hold("readback_mismatch", reference=ref)
    receipt = sign(
        key, dict(**expected, kind="delivery", at=now, publisher=who, approval=digest(approval))
    )
    latest = digest(receipt)
    answer = dict(
        decision="published",
        reference=ref,
        head=latest,
        approval=approval,
        patch=result["patch"],
        receipt=receipt,
    )
    verify_delivery(answer, pin, ref, latest)
    if not current:
        db.execute(
            "INSERT INTO promoted VALUES(?,?,?,?)", (*scope, packet.before.identity(), latest)
        )
    db.execute("INSERT INTO promoted VALUES(?,?,?,?)", (*scope, packet.after.identity(), latest))
    db.execute(
        "INSERT OR REPLACE INTO baselines VALUES(?,?,?,?,?)",
        (*scope, packet.after.identity(), latest, packet.after.lock.subject),
    )
    db.execute(
        "UPDATE requests SET state='published',receipt=? WHERE tenant=? AND product=? AND reference=?",
        (encode(receipt), *ident),
    )
    return answer
