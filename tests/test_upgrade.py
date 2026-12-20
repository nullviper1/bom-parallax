import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from parallax.migrations import UPGRADES, V1, upgrade, validate, version
from parallax.service import BASE, SERVICE, Service, generate, open_db, provision


@pytest.fixture
def old(tmp_path: Path) -> Path:
    path = tmp_path / "old.db"
    path.touch()
    generate(path.with_name(path.name + ".key"))
    with closing(open_db(path)) as db:
        db.executescript(BASE + V1)
        db.execute("INSERT INTO config VALUES('g',?,42)", (SERVICE,))
        db.execute("INSERT INTO baselines VALUES('n','product','source','checkpoint','product@1')")
        db.execute(
            "INSERT INTO requests VALUES('n','product','a','g','agent',X'7B7D','h',NULL,42,'pending',NULL,NULL)"
        )
        db.execute("INSERT INTO pending VALUES('hash','ticket','n','agent',X'00',78)")
        db.execute("PRAGMA journal_mode=WAL")
    return path


def test_upgrade(old: Path) -> None:
    backup = old.with_suffix(".before")
    with pytest.raises(ValueError):
        Service(old)
    assert upgrade(old, backup) == upgrade(old, backup) == 2
    assert Service(old).generation == "g"
    with closing(open_db(old)) as db:
        assert db.execute("SELECT count(*) FROM pending").fetchone()[0] == 0
        assert db.execute("SELECT frozen FROM recovery").fetchone()[0] == 1
        assert db.execute("SELECT state FROM requests").fetchone()[0] == "archived"
    with closing(open_db(backup, readonly=True)) as db:
        validate(db)
        assert version(db) == 1
        assert db.execute("SELECT state FROM requests").fetchone()[0] == "pending"


def test_failure_rolls_back_and_recovers(old: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    backup = old.with_suffix(".save")
    with monkeypatch.context() as m:
        m.setitem(
            UPGRADES, 2, (*UPGRADES[2], "DELETE FROM baselines", "INSERT INTO absent VALUES(1)")
        )
        with pytest.raises(sqlite3.OperationalError, match="absent"):
            upgrade(old, backup)
    for path in (old, backup):
        with closing(open_db(path)) as db:
            validate(db)
            assert version(db) == 1
            assert db.execute("SELECT head FROM baselines").fetchone()[0] == "checkpoint"
            assert (
                db.execute("SELECT name FROM sqlite_schema WHERE name='recovery'").fetchone()
                is None
            )
    with pytest.raises(FileExistsError):
        upgrade(old, backup)
    new = old.with_suffix(".stage")
    new.write_bytes(backup.read_bytes())
    assert upgrade(new, old.with_suffix(".second")) == 2
    recovery = old.with_suffix(".restore")
    assert provision(recovery, new) != "g"
    with closing(open_db(recovery)) as db:
        assert db.execute("SELECT head FROM baselines").fetchone()[0] == "checkpoint"
        assert db.execute("SELECT frozen FROM recovery").fetchone()[0] == 1


def test_future_format(old: Path) -> None:
    with closing(open_db(old)) as db:
        db.execute("PRAGMA user_version=99")
    with pytest.raises(ValueError):
        upgrade(old, old.with_suffix(".save"))
