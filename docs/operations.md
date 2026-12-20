# Operator runbook

## Choose a deployment

For one workstation, use `collect` and `check` from the [local trial](../README.md#run-locally). Keep the product export folder on encrypted storage. A preview is sufficient for investigation. It cannot authorize a customer release.

For a managed release team, use the service to keep reviewed evidence and serialize updates. The supported reference configuration is one dedicated Linux container, port 8794 bound only to 127.0.0.1, a local named volume, read-only root filesystem, 1 GiB memory limit and two CPU limit. The recovery unit is a single installation. Do not put SQLite on network storage or run multiple independent writers for the same product.

For a larger company, dedicate one installation per trust boundary with an internal build collector, independent approval workstation and restricted artifact staging service. Run this CLI through approved local sessions on the trusted host. Retain independent receipt heads and deployment pins in your existing evidence store. The engine assumes customer-controlled access policies, encrypted volumes, identity lifecycle and network isolation. The tested deployment is the single-host Compose service. SSO, mutual TLS gateways, artifact repository adapters, multi-region replication and managed key services are customer integrations outside this release. Avoid mounting the Docker socket or distributing DB access to operators. Administrators on this host are trusted.

## Disposable rehearsal

Run from a [development installation](../README.md#run-locally) in Bash with Docker Compose v2 and a fresh project name. The test generates local keys, holds an incomplete submission, collects valid evidence, restarts the service after approval, rejects the wrong readback, verifies a real receipt and checks backup recovery. The optional corpus mode exercises two real node-glob releases.

```bash
export COMPOSE_PROJECT_NAME=parallax-check-trial APP_PORT=18796
docker compose build
docker compose run --rm -T --no-deps api bom-parallax init /state/app.db
docker compose up -d --no-build --wait
python -m scripts.smoke
# Optional after generating the reference corpus
# python -m scripts.smoke --corpus private/corpus
docker compose down -v
```

The last command permanently removes only that disposable project's storage. Use a separate project for the following manual trial.

## Human review from end to end

Open a new Bash session with the Python environment active. Keep the same Compose project name and port across restarts. Run initialization exactly once. Retain the public pin and generation in a separate authenticated store.

```bash
set -euo pipefail
umask 077
export COMPOSE_PROJECT_NAME=parallax-pilot APP_PORT=8794
docker compose build
docker compose run --rm -T --no-deps api bom-parallax init /state/app.db
docker compose up -d --no-build --wait
curl --fail --silent http://127.0.0.1:8794/healthz
ops() {
  docker compose exec -T api bom-parallax "$1" /state/app.db "${@:2}"
}
generation=$(ops info)
pin=$(ops pin)
printf '%s\n' "$generation" "$pin"
lab=$(mktemp -d)
```

The single-operator key loop below is **only for a synthetic rehearsal**. Each real participant generates a private file with `bom-parallax keygen` under their own account. Give the administrator only the printed public key for `enroll`. Use restrictive permissions, including explicit ACLs on Windows. Assign separate humans and unique keys to all three roles. Product `studio` and tenant `north` below are sample handles.

```bash
for role in admin producer reviewer publisher reader
do
  pub=$(bom-parallax keygen "$lab/$role.key")
  ops enroll north "$role" "$role" studio "$pub"
done
signed() {
  bom-parallax call --port "$APP_PORT" -- north "$1" "$2" "$lab/$1.key" "$generation"
}
field() {
  python -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}
```

**Producer.** Confirm the requested scope and product mapping. Obtain both builds, run both exporters under controlled options on each and keep the original files. When using your own evidence, replace the fixture directories with those documented in the [input contract](contract.md). Preserve the approved baseline lock byte for byte. Establish that inputs are complete before supplying the flag. Read the preview and check each disputed membership.

```bash
bom-parallax collect studio fixtures/before fixtures/after --scope runtime --complete > "$lab/packet.json"
bom-parallax check "$lab/packet.json" --out "$lab/preview"
printf '{}' | signed producer head > "$lab/parent.json"
bom-parallax proposal "$lab/packet.json" "$lab/parent.json" | signed producer submit > "$lab/pending.json"
ref=$(field reference < "$lab/pending.json")
printf '{"reference":"%s"}\n' "$ref" > "$lab/request.json"
```

**Reviewer.** Inspect the restricted review, verify the producer, product, prior head and source provenance against independent records. Collect again from independently retrieved copies of the same six immutable files. A fresh export with a different timestamp will change the file digest. Review the HTML and patch before signing. For an unacceptable change, pipe the request into `signed reviewer reject` and stop.

```bash
signed reviewer review < "$lab/request.json" > "$lab/review.json"
bom-parallax collect studio fixtures/before fixtures/after --scope runtime --complete > "$lab/independent.json"
bom-parallax check "$lab/independent.json" --out "$lab/reviewer"
bom-parallax approval "$lab/independent.json" "$lab/review.json" | signed reviewer approve > "$lab/approved.json"
```

**Publisher.** Stage the exact target inventory through your own artifact system. Read back the file from the intended destination and obtain the accepted lock independently. In this rehearsal the readback is a separate local copy. The CLI builds the observation and checks it against the acceptance. The server records a delivery only after comparing readback, baseline, active roles and expiry. It never transmits a customer file. Promote the externally staged file only after receipt verification. If external promotion fails, stop, retain the acceptance, reconcile actual customer delivery and escalate to the release owner.

```bash
cp fixtures/after/cyclonedx-prod.json "$lab/staged.json"
lock=fixtures/after/package-lock.json
bom-parallax delivery "$lab/approved.json" "$lab/staged.json" "$lock" | signed publisher publish > "$lab/evidence.json"
head=$(printf '{}' | signed reader head | field head)
bom-parallax verify "$lab/evidence.json" "$lab/staged.json" "$lock" "$pin" "$ref" "$head"
printf '{}' | signed reader metrics
printf '{"after":0}' | signed admin audit
```

Store the trusted head and reference outside this installation before proceeding. Retain signed evidence, source digests and the current signing pin under the organization's retention policy. Each receipt includes the prior head. Recheck that linkage against your external checkpoints. A standalone receipt does not establish global history completeness.

## Failure and support

| Observation | Operator action |
| --- | --- |
| `hold` or unexpected gap | Inspect review.html, rule IDs and the specific missing or extra PURLs. Re-export the source or correct the profile. No bypass flag exists |
| `baseline_moved` | Read the new head. Acquire the accepted lock and both reports for the new baseline and repeat review |
| `readback_mismatch` | Stop release. Confirm destination, bytes, line endings and lock source |
| `request_not_live` | Read status. Recollect and obtain new approval if expired |
| Lost response | Read head, status and evidence using the reference. Do not assume a failed network response undid the transaction |
| Unavailable writer or clock regression | Freeze changes, check disk, clock and service generation. Follow [recovery](maintenance.md) |
| Compromised key | Another administrator runs `printf '{"actor":"reviewer"}' | signed admin revoke` for the affected actor. Enroll a new handle and key. Recheck unsettled reviews |

CLI exit 0 indicates a successful operation or reviewable preview. Exit 1 represents a business hold. Exit 2 covers invalid inputs, inaccessible service and denied HTTP requests. For production wrappers fail closed on any unexpected return. Audit pagination uses the last sequence as `after`. Metrics counts are stored states. Expired is a subset of pending and approved. Review both counts before deciding whether work is outstanding.

## Pilot scorecard

Use one product and at least ten historical release pairs with a customer-owned reference list of changes and exceptions. Compare the existing workflow, a matched-scope diff and this review. Require no incorrectly accepted incomplete inventory, no stale or conflicting promotion, verified independent receipts and a successful isolated restore. Count false holds, missing evidence and time per decision. Keep the procedure in shadow mode until the buyer confirms it adds value. Stop if a simpler existing control provides equivalent evidence. Removal and key disposal are in the [maintenance guide](maintenance.md).
