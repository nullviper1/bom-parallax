# BOM Parallax

[![CI](https://github.com/nullviper1/bom-parallax/actions/workflows/ci.yml/badge.svg)](https://github.com/nullviper1/bom-parallax/actions/workflows/ci.yml)

**Your supplier changed the build and the SBOM export in the same release. Which dependencies actually changed?**

A full SPDX inventory and a runtime CycloneDX inventory can disagree even when both describe the same source tree. Treating the difference as a removal can close a review on a package that still ships. BOM Parallax checks both exports on both builds, tests the requested inventory against the npm lock and records what an independent publisher actually read back.

[Release downloads](https://github.com/nullviper1/bom-parallax/releases/tag/v1.0.0) · [Run a pilot](docs/operations.md) · [Benchmark](docs/benchmark.md) · [Protocol](docs/contract.md) · [Maintenance](docs/maintenance.md)

![BOM Parallax separating a real removal from a scope-only change](docs/demo.png)

*Drawn from the real output of `bom-parallax demo`.*

## See the distinction

```console
$ bom-parallax demo
{
  "mixed_removals": [
    "pkg:npm/fixture-kit@2.0.0",
    "pkg:npm/parser@1.0.0"
  ],
  "release_removals": [
    "pkg:npm/parser@1.0.0"
  ],
  "scope_only": [
    "pkg:npm/fixture-kit@2.0.0"
  ]
}
```

`fixture-kit` is still in both full inventories. Both target inventories omit it. The parser changed version. That answers the membership question. A different check decides whether omitting a component was appropriate.

The [downloadable review page](reports/example.html) shows a harder case. A production dependency is absent from the new target. Open the HTML locally or inspect the [JSON evidence](reports/example.json) and [SARIF](reports/example.sarif). A hold produces no publishable patch.

## Run locally

The Linux amd64 archive includes the CLI. Download all release assets to a new directory, authenticate the release source independently and check the manifest before loading the image.

```bash
sha256sum -c SHA256SUMS
docker load -i bom-parallax-1.0.0-linux-amd64.tar.gz
docker run --rm --read-only --network none --cap-drop ALL --tmpfs /tmp:size=32m bom-parallax:1.0.0 bom-parallax demo
```

For a source trial use CPython 3.12. These examples use Bash. On Windows create the environment with `py -3.12 -m venv .venv` and activate it with `.venv\Scripts\Activate.ps1`.

```bash
git clone --branch v1.0.0 https://github.com/nullviper1/bom-parallax.git
cd bom-parallax
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation .
umask 077
mkdir -p private
bom-parallax collect studio fixtures/before fixtures/after --scope runtime --complete > private/packet.json
bom-parallax check private/packet.json --out private/preview
```

Open `private/preview/review.html`. Run `check` into a new folder every time. The bundled data is synthetic. Use `--complete` only after verifying the scope, custody and coverage of all six inputs. A successful preview means the change can go to a reviewer. The [three-role service](docs/operations.md) is required for a signed receipt.

## How it works

| Evidence | Previous build | Candidate build |
| --- | --- | --- |
| Full inventory | SPDX 2.3 | SPDX 2.3 |
| Customer profile | CycloneDX 1.5 or 1.6 | Same version and scope |
| Source declaration | npm package-lock v2 or v3 | npm package-lock v2 or v3 |

```mermaid
flowchart LR
  A[Old full and target] --> M[Four presence flags per PURL]
  B[New full and target] --> M
  M --> D[Release estimate and target delta]
  L[Two npm locks] --> C[Scope and hash checks]
  D --> C
  C -->|Gap or ambiguity| H[Hold with evidence]
  C -->|Consistent| S[Producer submits]
  S --> R[Reviewer independently recomputes]
  R --> P[Publisher reads staged files]
  P -->|Exact match| T[Atomic baseline and signed receipt]
  T --> V[Offline verification against trusted head]
```

For each package URL, keep presence in all four reports. Compare the union of the two views on each side to estimate additions and removals. Compare the two target views separately for the proposed **membership patch**. Check each view against the corresponding lock and scope. Retain ambiguous rows as indexed evidence with a digest. A differing content claim, unsupported identity, missing strong hash or unexplained omission stops publication. [Exact rules and formats](docs/contract.md)

The service records acceptance of an inventory staged by a separate system. It has no upload, registry lookup, dependency installation, code execution or vulnerability detection step. A receipt binds the evidence and reported delivery. The organization remains responsible for source authenticity and destination access.

## Evidence from real releases

[Six open-source projects](fixtures/sources.json), 12 tagged manifests, 12,143 locked installation paths, 10,322 build-specific package coordinates and 36 native npm exports per pass. Two local runs used the same versions and agreed on every non-timing result.

| Method for estimating all dependency additions and removals | True changes found | False changes | Missed changes | F1 |
| --- | ---: | ---: | ---: | ---: |
| Old full SPDX against new runtime CycloneDX | 1,035 | 3,987 | 1,123 | 0.288301 |
| Both full SPDX reports | 2,158 | 1 | 0 | 0.999768 |
| Four-view reconstruction | 2,158 | 1 | 0 | 0.999768 |

If you only need source dependency changes, compare both locks directly. Matched full reports also tied the four-view method on these data. The operational reason to collect the extra views is to explain reporting shifts and test the actual customer inventory. The runtime target check found **124 missing coordinates out of 308 expected** under the stated non-development rule. Five of six runtime comparisons held. The single incorrect release estimate involved a qualified identity in a held comparison. No published inventory was approved from that case.

Policy evaluation p95 was 34.4362 ms and 55.4755 ms over 60 timed calls per run on Windows. These figures exclude generation, parsing, API requests and operator time. Both formatters share npm and the reference uses the same locks. This is a controlled export migration replay. It cannot prove which files ran in production. [Methods, project breakdown and failure analysis](docs/benchmark.md)

## Why use it

The [SEI harmonization exercise](https://www.sei.cmu.edu/blog/7-recommendations-to-improve-sbom-quality/) reviewed 243 submissions and describes differences in coverage and dependency interpretation. An [Anchore user report](https://github.com/anchore/syft/issues/1260) illustrates how a team comparing two inventories struggled to explain counts and repetition.

[CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli) handles conversions, validation and diffs. [sbomlyze](https://github.com/rezmoss/sbomlyze) compares components and hashes across files. Use those when a pairwise change report suffices. This workflow requires matched controls, explicit scope and a second operator who can independently corroborate the handoff.

## Trust boundaries

| Failure | Control | Dependency |
| --- | --- | --- |
| Reporting change looks like dependency removal | Preserve both views at each release | Both exports represent the documented build |
| Two rows disagree on identity | Strict npm subset, strong hash comparison, explicit holds | Accurate lock and producer configuration |
| Reviewer approves stale evidence | Packet and report digests, timed approval, independent recomputation | Distinct operators, trusted keys and UTC |
| Parallel changes replace one another | Parent checkpoint and serialized SQLite transaction | Single authoritative service per product |
| Destination returns different bytes | Raw target, lock and parsed projection digests | Honest independent destination readback |
| State is rolled back | External receipt head, new generation and recovery hold | Independent checkpoints and tested backups |

## Verification

```bash
ruff check .
ruff format --check .
mypy --strict
bandit -q -r parallax scripts
python -m pytest --cov=parallax --cov-fail-under=80 -q
python -m scripts.verify
```

[Security policy](SECURITY.md) · [Version history](CHANGELOG.md) · [MIT license](LICENSE). Corpus projects retain their own licenses. No third-party source or package payloads are bundled.
