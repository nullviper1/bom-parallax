# Patches, upgrades and recovery

BOM Parallax 1.0.0 uses API v1, packet and proof schema `"1"` and SQLite schema 2. The first public release includes a migration from the project's internal schema 1 precursor. Clients reject unexpected input fields. Changes to coordinate rules, evidence meanings, required fields, signing bytes, safety decisions or policy semantics require explicit compatibility review. Introduce a new major wire version for incompatible changes and keep the old verifier for as long as its receipts are retained.

## Patch process

1. Apply updates in a reviewed branch. Dependabot checks pip, Docker and GitHub Actions weekly. Verify publisher, change notes, license and available wheels. Compare lock changes before approving them. Never resolve a hash mismatch by accepting a new hash without checking the upstream artifact.
2. Update exact direct pins in `pyproject.toml` and sync the build backend in `requirements-build.in`. Use a trusted index and approved uv version. The reference build used uv 0.13.15. Use `--upgrade-package NAME` for targeted transitive updates.

```bash
uv pip compile requirements-build.in --python-version 3.12 --generate-hashes --universal -o requirements-build.txt
uv pip compile pyproject.toml --python-version 3.12 --generate-hashes --universal -o requirements.txt
uv pip compile pyproject.toml --extra dev --python-version 3.12 --generate-hashes --universal -o requirements-dev.txt
docker buildx imagetools inspect python:3.12-slim
```

3. Confirm supported platforms and provenance before replacing both FROM digests. Keep the package version, Dockerfile install constraint, CI smoke image and Compose tag synchronized. Review GitHub Actions by full commit SHA. Pin an independent distribution digest for any new benchmark tool. Preserve the earlier reports and document a tooling change as a separate comparison.
4. Recreate a clean environment, run [verification](../README.md#verification), both [reference profiles](benchmark.md) and the [isolated deployment](operations.md#disposable-rehearsal). Review changes to the schema, synthetic controls and checked-in reports. Verify live recovery with a copied volume. GitHub Actions tests Windows and Linux, a container restart, a failed DDL transaction and receipt consistency. The additional workflow dispatch regenerates the corpus on Linux.
5. Retain the previous release image, wheel, pinned keys, trusted heads and verified matching backup. Stop intake and resolve all live approvals before cutover. Do not mix servers or reuse old authorization tickets. Keep a staffed rollback window.

## Consistent backup

Use the fixed Compose project and port from your installation. Run on the trusted administrative host. Preserve the public signing key, generation, product heads and matching evidence externally first. Never copy a live SQLite file by itself. The following exports a standalone backup to a new location and checks integrity. Store the result encrypted off-host with its digest independently authenticated.

```bash
set -euo pipefail
umask 077
archive=$(mktemp -d)
name="backup-$(date -u +%Y%m%dT%H%M%SZ).db"
docker compose exec -T api bom-parallax backup /state/app.db "/state/$name"
docker compose cp "api:/state/$name" "$archive/$name"
python - "$archive/$name" <<'PY'
import sqlite3, pathlib, sys
uri = pathlib.Path(sys.argv[1]).resolve().as_uri() + "?mode=ro&immutable=1"
with sqlite3.connect(uri, uri=True) as db:
    assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert not db.execute("PRAGMA foreign_key_check").fetchall()
    assert db.execute("PRAGMA user_version").fetchone()[0] == 2
    assert db.execute("SELECT service FROM config").fetchone()[0] == "bom-parallax/v1"
PY
sha256sum "$archive/$name"
```

An on-volume snapshot is temporary staging. Set backup frequency and restore-time objectives with the buyer. The database contains restricted component lists, handles, digests and operator histories. It does not include the service or user private keys.

## Offline migration and failure handling

Use the new wheel with the service stopped. Stage a standalone database on encrypted local storage and run `bom-parallax upgrade working.db pre-upgrade.db` there. Upgrade locks writers, checks integrity, makes a backup at a new path, checks the backup and applies ordered statements in a single transaction. A current database returns 2 without creating a redundant backup. Unknown versions fail closed. Migration to schema 2 freezes existing product baselines, archives outstanding proposals and clears pending proof material. Test the previous and new readers on compatible copies only.

An unsuccessful upgrade leaves the old schema intact. Quarantine the failed working file, verify version, integrity, heads and row counts against the protected backup. Restore a copy under the last compatible release or retry the corrected migration on a separate candidate with a different backup name. Never run an old binary on a newer schema. [Tests](../tests/test_upgrade.py) exercise rollback after a write inside a failed migration, re-upgrade from the saved copy and restore with the earlier head preserved. Keep one authoritative writer during any switch. Reconcile external delivery independently before enabling new submissions.

## Restore rehearsal

Use the application backup only. Check its digest and schema before proceeding. Create a **new, isolated** project on a different port, using the same shell variables from the backup example. The following runs as the unprivileged service user. Keep the restored project disconnected from all promotion jobs.

```bash
export COMPOSE_PROJECT_NAME=parallax-recovery APP_PORT=18797
docker compose run --rm -T --no-deps api python -c 'import os,shutil,sys
os.umask(0o077)
with open("/state/input.db","xb") as dst:
    shutil.copyfileobj(sys.stdin.buffer,dst)' < "$archive/$name"
docker compose run --rm -T --no-deps api bom-parallax restore /state/app.db /state/input.db
docker compose up -d --no-build --wait
docker compose exec -T api bom-parallax pin /state/app.db
docker compose exec -T api bom-parallax info /state/app.db
```

Restore rotates the generation and service signing key, disables every old identity, removes pending credentials, archives outstanding approvals and freezes known product heads. Use new handles and keys. Verify old receipts with their original pin. Check every product against an independent list of expected products, the externally retained head and the staged files. An older snapshot might lack a product completely. Keep all producer enrollments disabled until an administrator completes that inventory check.

For each matching frozen product supply `recover` with its trusted head and the SHA-256 digest of a separately retained reconciliation record. Confirm the head is unfrozen, provision fresh operators and require fresh proposals. A digest is an operator attestation. The application does not inspect the reconciliation file. A missing or different external head requires escalation and a newer known-good copy. Do not use recovery to override a disputed delivery. A non-authoritative test instance must never accept customer traffic.

## Retirement

Stop intake and external release jobs. Resolve disputed deliveries with the product owner. Export signed evidence and heads, revoke identities and run `docker compose down` with the correct project name. Confirm retention obligations before any deletion. Only use `docker compose down -v` on a disposable or explicitly retired volume. Separately retire encrypted backups, staging directories, scratch projections, local key files, logs and virtual environments. There is no automatic record expiry or deletion of audit data. Keep retention periods bounded by operating separate tenant or pilot volumes.
