"""Offline, backup-first SQLite format upgrades for inventory acceptance."""

import sqlite3
from contextlib import closing
from pathlib import Path

V1 = """
CREATE TABLE requests(
 tenant TEXT, product TEXT, reference TEXT, generation TEXT NOT NULL, creator TEXT NOT NULL,
 packet BLOB NOT NULL, report_hash TEXT NOT NULL, parent TEXT, opened INTEGER NOT NULL,
 state TEXT NOT NULL, approval BLOB, receipt BLOB,
 PRIMARY KEY(tenant,product,reference));
CREATE TABLE baselines(
 tenant TEXT, product TEXT, build TEXT NOT NULL, head TEXT NOT NULL, subject TEXT NOT NULL,
 PRIMARY KEY(tenant,product));
CREATE TABLE promoted(
 tenant TEXT, product TEXT, build TEXT, head TEXT NOT NULL,
 PRIMARY KEY(tenant,product,build));
PRAGMA user_version=1;
"""
UPGRADES = {
    2: (
        "CREATE TABLE recovery(tenant TEXT, product TEXT, frozen INTEGER NOT NULL, evidence TEXT, PRIMARY KEY(tenant,product))",
        "INSERT INTO recovery SELECT tenant,product,1,NULL FROM baselines",
        "UPDATE requests SET state='archived' WHERE state IN ('pending','approved')",
        "CREATE INDEX queue ON requests(tenant,product,state,opened)",
    )
}
CURRENT = max(UPGRADES)
SCHEMA = (
    V1
    + "".join(sql + ";" for target in range(2, CURRENT + 1) for sql in UPGRADES[target])
    + f"PRAGMA user_version={CURRENT};"
)


def version(db: sqlite3.Connection) -> int:
    return int(db.execute("PRAGMA user_version").fetchone()[0])


def validate(db: sqlite3.Connection) -> None:
    if (
        db.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
        or db.execute("PRAGMA foreign_key_check").fetchone() is not None
        or db.execute("SELECT service FROM config").fetchone()[0] != "bom-parallax/v1"
    ):
        raise ValueError("incompatible database")


def upgrade(path: Path, backup: Path) -> int:
    """Use with service stopped. Lock out writers and back up via a separate reader."""
    from .service import open_db

    with closing(open_db(path)) as db:
        db.execute("BEGIN IMMEDIATE")
        validate(db)
        original = version(db)
        if original == CURRENT:
            return original
        if not 1 <= original < CURRENT:
            raise ValueError("unsupported database version")
        backup.touch(mode=0o600, exist_ok=False)
        with closing(open_db(path)) as reader, closing(open_db(backup)) as dst:
            reader.backup(dst)
            validate(dst)
            if version(dst) != original:
                raise ValueError("invalid pre-upgrade backup")
            dst.execute("PRAGMA journal_mode=DELETE")
        for target in range(original + 1, CURRENT + 1):
            for statement in UPGRADES[target]:
                db.execute(statement)
            db.execute(f"PRAGMA user_version={target}")
        db.execute("DELETE FROM pending")
        validate(db)
        db.commit()
        return version(db)
