# Case study · changing the inventory profile during an upgrade

A release owner changes both the source version and the customer export profile. A conventional comparison of the previous full report with the new target conflates source changes and reporting differences. Can a matched control reconstruct the membership change and show where a target falls short of a stated policy?

## Reproduce

Use CPython 3.12 and the [development installation](../README.md#run-locally). Generation requires Node.js 26.15.0 and npm 11.21.3. The [manual CI workflow](../.github/workflows/ci.yml) shows the exact pinned npm archive, digest check and `--npm-cli` option. The default uses the installed npm CLI. No package installation, build script or dependency network access is necessary for the corpus.

```bash
python scripts/evaluate.py private/corpus --fetch --generate --out private/run.json
python -m scripts.verify private/run.json
python scripts/evaluate.py private/corpus --out private/reuse.json
python -m scripts.verify private/reuse.json
```

The first command downloads only the pinned package.json, package-lock.json and license for each release. Verify your toolchain before starting. `--generate` writes fresh inventory files in the selected corpus directory. Source inputs are hash checked every time. Generated timestamps and serials vary. Verification compares outcome counts and scores, excluding timing, OS and Python version. An existing cache can be edited, so use a new directory and regenerate for a trusted comparison. [Source manifest](../fixtures/sources.json) · [Generator](../scripts/corpus.py) · [Evaluator](../scripts/evaluate.py)

## Population and licenses

| Project | Tags | License |
| --- | --- | --- |
| [Axios](https://github.com/axios/axios) | v1.7.9 → v1.13.2 | MIT |
| [Rollup](https://github.com/rollup/rollup) | v4.40.0 → v4.52.0 | MIT |
| [TypeScript](https://github.com/microsoft/TypeScript) | v5.8.3 → v5.9.3 | Apache-2.0 |
| [TypeORM](https://github.com/typeorm/typeorm) | 0.3.20 → 0.3.26 | MIT |
| [Newman](https://github.com/postmanlabs/newman) | v6.1.2 → v6.2.1 | Apache-2.0 |
| [node-glob](https://github.com/isaacs/node-glob) | v10.4.5 → v11.0.3 | ISC |

A convenience sample of six accessible, paired, non-workspace npm projects with v2 or v3 lockfiles. Excluded candidates included missing paired locks, lodash's v1 lockfiles and npm/cli workspaces. The manifest records all included tags, paths and file hashes. Every included pair was retained including ambiguous and held results. This repository publishes aggregate measurements and separately authored examples. Licenses stay with the downloaded inputs.

## Method

1. For each of 12 builds, run [npm sbom](https://docs.npmjs.com/cli/v11/commands/npm-sbom/) in a fresh directory with only the two manifests, using `--offline --ignore-scripts --package-lock-only`. Produce full SPDX and CycloneDX reports with `--include=dev` and an additional CycloneDX report with `--omit=dev`. No dependency code runs. The tools share a parser. The study tests a profile switch within one exporter, not cross-vendor accuracy.
2. Use an independent enumeration of lock package entries for reference labels. Count an exact signed event per case-sensitive npm name and version added or removed, with explicit alias targets and repeated locations collapsed. Per project compute differences separately before summing confusion counts. The union has 6,240 project-coordinate comparisons, drawn from 10,322 build-coordinate observations and 12,143 physical lock paths. The 20 synthetic regressions are excluded.
3. The reconstruction receives only four inventories. The mixed baseline compares old full SPDX with new target CycloneDX. The stronger matched comparator uses the two full SPDX reports. Repeat the experiment with both targets full as a control. Membership precision is TP/(TP+FP), recall TP/(TP+FN), F1 twice TP divided by twice TP plus FP and FN. There is no open-world true-negative denominator. False changes and misses are reported directly.
4. Check target conformance separately against the declared non-development rule or all-package rule. Following [npm's lockfile vocabulary](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/), a coordinate with at least one path lacking `dev: true` belongs in this trial's runtime profile. This policy includes optional dependencies. It is not a claim about npm's internal filtering or what's in a running container. The witness and the independent reference share the same source. A match here is a consistency check, not a ground-truth validation of runtime contents.

## Runtime profile results

| Project | True signed changes | Mixed false / missed | Reconstructed false / missed | Missing candidate records | Hold |
| --- | ---: | ---: | ---: | ---: | --- |
| Axios | 136 | 1,643 / 105 | 0 / 0 | 20 | R1, R5 |
| Rollup | 805 | 748 / 451 | 1 / 0 | 2 | R1, R3, R5 |
| TypeScript | 190 | 274 / 99 | 0 / 0 | 0 | No |
| TypeORM | 717 | 683 / 317 | 0 / 0 | 45 | R1, R3, R4 |
| Newman | 62 | 450 / 22 | 0 / 0 | 24 | R1, R5 |
| node-glob | 248 | 189 / 129 | 0 / 0 | 33 | R1 |
| **Total** | **2,158** | **3,987 / 1,123** | **1 / 0** | **124** | **5 of 6** |

Mixed precision, recall and F1 were 0.206093, 0.479611 and 0.288301. The reconstruction and matched full comparator both measured 0.999537, 1.000000 and 0.999768. A direct lock comparison is the reference and is preferable for a source-only diff. This study found no incremental membership advantage over the matched control. The additional target views reveal where evidence is lost. For example, node-glob's full profile was reviewable and its selected runtime view omitted 33 policy-required coordinates. A lock diff alone cannot inspect that delivered file.

Of 308 expected candidate runtime coordinates, 184 were represented and 124 absent from the supported projection. The independent check agreed on 124 missing and zero extra. Both the expected and observed runtime inventories for TypeScript were empty. A reviewable result there is weak evidence and should trigger a human scope check. A missing coordinate can be caused by policy, representation or a parser exclusion. This is not an attribution of a defect to upstream software.

**Full-scope control.** The mixed comparison now found all 2,158 changes with two false changes and no misses. The matched and four-view methods each retained one false change. Two of 5,294 candidate coordinates were missing in the supported projection. Four of six comparisons held including evidence-quality issues that an existence-only check would overlook.

**Failure analysis.** The one false removal occurred when the Rollup pair gained a qualified VCS identity for `@emmetio/css-parser@0.4.0`. The reference collapses to name and version while the strict projection refuses that qualifier. The ambiguous row was retained as an issue. No patch was authorized. The earlier TypeORM lock's root version differs from its release manifest. Legacy-only hashes also caused holds. These conservative outcomes require review. The study contains no independent human labels for whether a hold is commercially acceptable.

## Cost and limitations

| Run | Median ms | p95 ms |
| --- | ---: | ---: |
| [First](../reports/benchmark.json) | 15.2974 | 34.4362 |
| [Regenerated](../reports/repeat.json) | 15.5184 | 55.4755 |

Windows with CPython 3.12.16, one untimed warmup followed by five timed policy evaluations per pair and profile, 60 calls per pass. Nearest-rank p95 uses `perf_counter_ns`. The interval includes report construction, membership checks, content comparisons and digests on parsed data. Parsing, CLI, export generation, storage, authorization and service latency are excluded. Two profiles reuse the same locks. Observations are correlated. There is no claim of production throughput or estimated incident reduction.

In the local signed deployment rehearsal, the runtime comparison for node-glob held and its full-profile comparison produced a verified 129-addition, 119-removal membership patch after restart. No change was sent to a third-party system. Run the [Compose trial](operations.md#disposable-rehearsal) with the generated corpus to reproduce that step.
