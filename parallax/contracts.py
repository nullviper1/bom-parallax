"""Projection v1 is the only customer inventory accepted by the service."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

type Json = dict[str, Any]
type Scope = Literal["all", "runtime"]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Label = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")]
PURL_RE = r"^pkg:npm/(%40[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+@[0-9][0-9A-Za-z.+_-]*$"
Coordinate = Annotated[str, Field(pattern=PURL_RE, max_length=320)]
Fingerprint = Annotated[str, Field(pattern=r"^(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$")]
MAX_PACKET = 15 * 1024 * 1024


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


def encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def digest(value: object) -> str:
    return sha(encode(value))


def unique(pairs: list[tuple[str, Any]]) -> Json:
    if len(pairs) != len(dict(pairs)):
        raise ValueError("duplicate key")
    return dict(pairs)


def reject(value: str) -> None:
    raise ValueError("nonfinite number")


def document(path: Path) -> tuple[str, Json]:
    with path.open("rb") as stream:
        raw = stream.read(32 * 1024 * 1024 + 1)
    if len(raw) > 32 * 1024 * 1024:
        raise ValueError("file too large")
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique, parse_constant=reject)
    if type(value) is not dict:
        raise ValueError("object required")
    return sha(raw), value


def read(path: Path) -> Json:
    return document(path)[1]


class Item(Model):
    purl: Coordinate
    fingerprint: Fingerprint | None


class Declared(Item):
    runtime: bool
    copies: int = Field(ge=1, le=100000)


class Problem(Model):
    index: int = Field(ge=0)
    reason: Literal["identity", "hash", "duplicate_reference", "unsupported", "path", "nested"]
    token: Digest


class Evidence(Model):
    subject: Coordinate
    file: Digest
    issues: list[Problem] = Field(max_length=5000)


class Inventory(Evidence):
    format: Literal["SPDX-2.3", "CycloneDX-1.5", "CycloneDX-1.6"]
    items: list[Item] = Field(max_length=5000)


class Witness(Evidence):
    items: list[Declared] = Field(max_length=5000)


class Build(Model):
    full: Inventory
    target: Inventory
    lock: Witness

    @model_validator(mode="after")
    def formats(self) -> Self:
        if self.full.format != "SPDX-2.3" or not self.target.format.startswith("CycloneDX-"):
            raise ValueError("expected SPDX and CycloneDX")
        return self

    def identity(self) -> str:
        return digest([self.lock.subject, self.lock.file])


class Packet(Model):
    schema_version: Literal["1"]
    product: Label
    scope: Scope
    before: Build
    after: Build
    complete: bool

    @model_validator(mode="after")
    def bounded(self) -> Self:
        if len(encode(self.model_dump())) > MAX_PACKET:
            raise ValueError("projection too large")
        return self

    def pin(self) -> str:
        return digest(self.model_dump())
