"""The service signs receipts. Callers must obtain the correct public pin separately."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .contracts import Json, digest, encode

PREFIX = b"bom-parallax/v1/proof/"


def sign(key: Ed25519PrivateKey, body: Json) -> Json:
    return {"body": body, "signature": key.sign(PREFIX + encode(body)).hex()}


def verify(envelope: Json, pin: str, kind: str, reference: str) -> Json:
    body = envelope["body"]
    if (
        set(envelope) != {"body", "signature"}
        or body["kind"] != kind
        or body["schema_version"] != "1"
        or body["reference"] != reference
    ):
        raise ValueError("unexpected proof type or reference")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(
            bytes.fromhex(envelope["signature"]), PREFIX + encode(body)
        )
    except InvalidSignature:
        raise ValueError("proof signature") from None
    return dict(body)


def verify_delivery(bundle: Json, pin: str, ref: str, head: str) -> Json:
    approved = verify(bundle["approval"], pin, "approval", ref)
    delivered = verify(bundle["receipt"], pin, "delivery", ref)
    if (
        digest(bundle["receipt"]) != head
        or delivered["approval"] != digest(bundle["approval"])
        or delivered["patch"] != digest(bundle["patch"])
        or not approved["at"] <= delivered["at"] < approved["expires"]
        or any(
            delivered[k] != approved[k]
            for k in (
                "tenant",
                "generation",
                "product",
                "parent",
                "patch",
                "packet",
                "readback",
                "creator",
                "reviewer",
            )
        )
        or len({delivered["creator"], delivered["reviewer"], delivered["publisher"]}) != 3
    ):
        raise ValueError("delivery did not match approval")
    return delivered
