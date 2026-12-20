# Inventory handoff contract v1

## Files and identity

The normative signed command payload contains the [packet schema](packet-v1.schema.json). The CLI first projects local exports into this contract. The service sees normalized identities, counts, strong hashes, file digests and unresolved row tokens. It does not receive the original documents. Rebuild the projection from independently acquired inputs during review.

Each build directory supplies the following UTF-8 JSON files.

| Name | Contract |
| --- | --- |
| `spdx.json` | SPDX 2.3 JSON with SPDXRef-DOCUMENT, exactly one documentDescribes root, flat packages and an explicit npm PURL in externalRefs |
| `cyclonedx.json` | Full profile. CycloneDX 1.5 or 1.6 JSON with metadata.component as root and a flat components list |
| `cyclonedx-prod.json` | Runtime profile. Same structure, exported using the selected production scope |
| `package-lock.json` | npm lockfileVersion 2 or 3 with root metadata and the packages map |

Supply only the chosen CycloneDX file per build. Keep the version of this format fixed across the pair. Run the native format validators and verify the product, source commit and generator configuration upstream. This parser extracts a bounded subset. Unsupported layouts may be rejected or held. The synthetic example files only demonstrate the fields consumed by the adapter. Components with separate embedded inventories or linked workspaces need preprocessing under a reviewed mapping.

* Select one npm package and its declared versions. The root PURL and version bind the product in each view. For CycloneDX the root display name can be the directory, so the PURL identifies the root. The service's product label is a separate operator-defined access boundary. Check that mapping at enrollment.
* Require a single explicit, versioned `pkg:npm/...` coordinate per dependency. Preserve case, legacy uppercase names, namespaces and exact version spelling. Decode percent encoding once and represent a scope with `%40`. Reject qualified identities, subpaths, encoded path separators and versions outside the [v1 pattern](packet-v1.schema.json). Do not infer identity from a filename. Package name and version must agree with the coordinate.
* Identity is package-version membership. Lock entries under aliases use an explicit underlying name when present. Identical physical installations contribute their count. A coordinate is runtime-required if any occurrence lacks the boolean `dev: true` flag. This includes optional and platform-specific records. An enterprise policy that defines runtime differently needs a different versioned profile. This rule describes declared scope and cannot establish installed reachability.
* Compare one SHA-256 or SHA-512 content claim per component with matching claims across both builds. Absent or legacy-only hashes hold. Multiple strong claims in one export record are outside the profile. Conflicting values or unaligned algorithms across sources hold. The adapter does not download or hash package archives. File identity uses SHA-256 of the exact input bytes, including whitespace.
* Duplicate JSON fields and nonfinite numbers are rejected. A component with an unresolved PURL retains an index, reason and SHA-256 token in the projection. It cannot pass by disappearing from the comparison. Keep the corresponding raw files locally to inspect those tokens. Repeated references and duplicate export rows force a hold.

Limits are 32 MiB per input, 5,000 projected components per view, 5,000 unresolved tokens per view, 100,000 lock paths, 15 MiB canonical packet and 16 MiB request body. Use files small enough for the operator review response to fit the 32 MiB local reader. Do not split a product arbitrarily to bypass limits. Use lowercase product handles of at most 64 characters. Normalized JSON is serialized with sorted keys, ASCII escaping, no insignificant spaces and no NaN values.

## Reading a comparison

Let A0 and A1 be the full views before and after the release. Let B0 and B1 be their target-profile counterparts. For each PURL write a four-bit observation in the order A0, B0, A1, B1.

| Example | Interpretation |
| --- | --- |
| 1111 | Stable membership in all views. Hash checks still apply |
| 1010 | Present in both full reports and absent from both targets. Check the profile before treating this as expected |
| 1110 | Still observed after the release. Lost target visibility. Check the lock for a real scope change |
| 1100 | Disappeared from both reports for the candidate build |
| 0011 | Appeared in both candidate reports |

The release estimate is a signed set difference of `A0 ∪ B0` and `A1 ∪ B1`. The mixed comparison uses A0 and B1. The deliverable membership patch compares B0 and B1. Versions are separate coordinates. A version replacement is one removal and one addition. The patch contains no file contents or dependency graph. In each gap list, `add` means missing from that export and `remove` means outside its declared scope. These are diagnostics. No file is rewritten.

| Rule | Weight | Examples |
| --- | ---: | --- |
| R1 | 65 | Missing required dependency or extra reported package |
| R2 | 95 | Contradictory or incomparable strong hashes |
| R3 | 75 | Duplicated or unresolved claims |
| R4 | 90 | Product mismatch, stale parent, expired decision, wrong readback |
| R5 | 80 | Incomplete input, missing strong hash, revoked prerequisite |

Add each distinct weight once and cap at 100. Every rule holds the operation regardless of score. A hold never emits a membership patch. A valid offline comparison returns `review`. Protocol errors and authorization refusals are separate from scored decisions.

## Lifecycle

```mermaid
stateDiagram-v2
  [*] --> Pending: submit consistent packet
  Pending --> Approved: independent report and patch digests
  Approved --> Published: matching readback and parent
  Pending --> Rejected: reviewer rejects
  Approved --> Rejected: reviewer rejects
  Pending --> Withdrawn: producer or admin
  Approved --> Withdrawn: producer or admin
  Pending --> Expired: one hour elapsed
  Approved --> Expired: first deadline reached
  Pending --> Archived: restore
  Approved --> Archived: restore
```

Pending lifetime is 3,600 seconds. Approval shortens the remaining window to at most 900 seconds. Deadlines are exclusive. Readback mismatch leaves the candidate uncommitted. Withdraw a wrong candidate. A successful competing publication makes older approvals stale. The next submission must reference the latest head and start from the prior accepted lock digest and subject. On the first submission `parent` is null. The operator must authenticate the original baseline outside this service. The first delivery registers both endpoints. The same subject and lock digest cannot be promoted again. Different byte encodings of the same lock have distinct identities. This is an exact snapshot check, not semantic version ordering.

## API and authority

The [client and wire models](../parallax/service.py) and [operation models](../parallax/domain.py) define the protocol. The loopback API accepts bounded POST requests with Content-Length and application/json, without Origin or query parameters. `GET /healthz` checks that a write transaction and clock check can complete.

1. `POST /v1/challenge` sends tenant, actor, operation and the SHA-256 hex digest of canonical payload bytes. Validate the returned intent and pinned generation. The nonce expires after 30 seconds.
2. `POST /v1/exchange` supplies that challenge plus an Ed25519 signature over the ASCII prefix `bom-parallax/v1/` followed by the canonical challenge. Exchange once for a random 45-second ticket. At most 64 outstanding proofs per identity.
3. `POST /v1/call` carries the original intent, ticket and exact payload. Ticket consumption and state change share a serialized SQLite transaction. The service checks active enrollment on each call. Check decision even for HTTP 200. HTTP 400, 403 and 503 indicate malformed input, denied access and unavailable service. After an uncertain response read status and head before retrying.

| Operation | Role | Payload and result |
| --- | --- | --- |
| head, metrics | every enrolled product member | Empty object. Head and recovery flag, or stored state counts and expired count |
| submit | producer | Packet and parent digest or null. Returns pending reference and report digest or hold |
| status | any product member | Reference. Effective state and deadline |
| review | producer, reviewer, publisher, admin | Reference. Restricted snapshot, findings and patch |
| approve | reviewer | Reference, report digest and patch digest. Returns service-signed approval and its acceptance digest |
| reject | reviewer | Reference. Closes a pending or approved request |
| withdraw | original producer, admin | Reference. Cancels an outstanding request |
| publish | publisher | Reference, acceptance digest and independently observed file, subject, projection and lock digests. Returns evidence and new head |
| evidence | all product roles except reader | Reference. Retrieves a completed receipt with the approved membership patch |
| recover | admin | Trusted head and external evidence digest. Removes recovery hold after manual comparison |
| audit | admin | Optional `after` sequence. Up to 100 tenant events per page excluding audit reads |
| revoke | admin | `actor` handle. Immediate tenant-wide disable, excluding self |

A reference payload has the form `{"reference":"…"}` with 64 lowercase hex characters. Audit and revocation are tenant-wide. Other operations include the actor's enrolled product. The public signing pin verifies service statements, not raw operator signatures. [Receipt verification](../parallax/proofs.py) checks the version, kind, externally pinned reference and head, approval, time bounds, distinct roles, matching patch and delivery fields. Use `verify` with the actual staged files. External storage for heads and operator custody are required. No distributed transaction spans the service and your artifact repository.
