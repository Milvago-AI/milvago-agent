# Local release coordination

`macos-release-registry.py` coordinates one private directory retained by the
trusted parent. It records one edition/version claim, intentions before external
operations, and immutable results after independent verification. It does not
check remote release availability, Apple Team membership, signatures or installer
policy. Those checks remain required. No build, signing or publication authority
comes from a worker's JSON or from this local record alone.

The claim binds a coordinator nonce, Team ID, the complete native source freeze,
the resource reservation and resource freeze, and the reviewed build recipe.
`resource_reservation_sha256` hashes the complete resource reservation, including
its existing UUID; the coordinator nonce does not replace that UUID. A different
nonce or input cannot adopt the same edition/version. Every source, extension,
identity and toolchain change requires a new claim/version when the existing
claim no longer matches. Observing an unused remote tag is not an atomic remote
reservation and cannot prevent another workstation from choosing that version.

Keep the ledger outside every worker mount. Retain its non-inheritable directory
FD, with owner-only permissions and no granting ACL, for the complete operation.
The parent must load exactly reviewed module bytes: read through a retained FD,
verify their pinned digest and execute those bytes if loading a Python module.
Checking a pathname and then importing it again permits replacement in between.
The module has no relative project imports or credential access.

The retained directory must remain a linked private directory. Its stable
identity is dev/ino/mode/uid/gid; directory link counts can legitimately change
when publishing regular entries on APFS. An unlinked directory FD is refused,
and record files still require `nlink==1`. The real parent also checks the actual
BASE/operation/records names against its retained FDs before effects and after
final result IO, and synchronizes new directory ancestors before the record
barrier. These checks are separate from power-loss qualification.

`claim` returns only after synchronization. `start` writes and synchronizes an
exclusive intention before a build or signing operation starts. An existing
intention always refuses a new execution, including after a crash. `observe`
resynchronizes records for reconciliation but never permits repeating the
external operation. An intention without a usable result requires recovery of
that exact operation/output, or a new version; it must not be deleted to retry.
`finish` is called only after the whole worker has stopped, the parent has
captured its bounded output, and an independent verifier has accepted it.
Repeating the identical result is allowed; a different result cannot replace it.

Each result identifies its object type explicitly:

- `unsigned`: hash the canonical complete closed phase manifest, including all
  paths, sizes and hashes of binaries, Info, entitlements and resources. A hash
  of the executable alone is insufficient.
- `signed`: hash the complete verified role observation covering the actual
  signed binary or complete signed bundle and its unsigned/signed correspondence.
- `inputs/safari-extension/all`: hash the canonical Safari Agent-pin envelope.
  Its dependencies are both architecture-specific signed Agent observations.
- `inputs/containing-app/<target>`: hash the canonical App selected-Agent input.
  Its sole parent is the signed Agent observation for the same target. This
  result has kind `containing-app-agent-pin-input`; Safari keeps its distinct
  kind and two-Agent dependency. Unsigned App requires this exact parent result.
- `request/runtime-release/<target>`: hash the complete canonical output of the
  [measured runtime request producer](runtime-release-factory.md), at most16KiB.
  Dependencies retain both signed Agents, selected signed Verifier/Review/Provider
  and the exact global pins result. This is a distinct request slot, not an
  executable role, signed release, package source or signing authorization.

The fixed dependency graph requires unsigned before signed; signed Agent
observations before the common Safari pin input; that input before unsigned
Safari and signed Provider; the selected target Agent before App input and App
input before unsigned App; signed Safari/Provider before the complete signed
containing app; and the signed verifier before Review. A containing-app signed observation
covers the full assembled app, not the partial containing-app unsigned phase.
A Review signed observation covers the Review/verifier bundle. Parent record
hashes are checked from this same claim; inputs cannot cross versions or editions.
The Safari envelope already refers to the resource reservation. Store its hash
separately instead of adding it back into that reservation and creating a cycle.
The runtime request selects one thin architecture's file measurements without
weakening the two-Agent dependency. `finish` accepts coordinator-supplied object
digests; it does not establish that they came from this producer. Actual capture,
reverification, slot correspondence and source/recipe custody remain the trusted
coordinator's responsibility.

Records are bounded canonical JSON, created without overwrite or symlink
following. Unknown, truncated, linked or insecure records refuse the operation.
Write, sync and close errors are inconclusive; no error is proof of rollback or
of a durable unresolved marker. Darwin synchronizes file and directory metadata
before `F_FULLFSYNC` on the retained file descriptor. Failure closes the operation.
Native APFS, storage power-failure behavior and hardware honesty still require
qualification; this is not an absolute durability guarantee.

The caller must also verify the fixed ledger's namespace and prevent removal,
restoration of an old ledger, or parallel registries elsewhere. The module's
scope is one retained directory and a trusted parent, not a hostile root owner.
The current portable tests exercise the state/filesystem contract with synthetic
claims. They do not reserve a real release or supply a real Apple identity.

The [accepted unsigned capture transport](unsigned-capture.md) preserves the
complete phase and bytes across independent sandboxes. Its manifest and transfer
record do not by themselves authorize `finish`; the coordinator must compare
actual captures, context, recipe and exact slot under the same claim.

The [measured factory recipe](factory-recipe.md) now has a closed schema and
actual readonly tool-content comparisons. The future coordinator must compare
its exact approved digest to `claim.recipe_sha256` and the accepted phase before
`finish(unsigned)`. The ledger itself still accepts coordinator-supplied digests;
it neither measures tools nor verifies the effective launch or recipe approval.

## Durable unsigned operation declarations

`begin_unsigned_operation` records one nonce, the complete unsigned intention,
the seven context commitments and all three `build`/`verify`/`reverify` launch
declarations. The source claim already commits edition/release/Team and source
identity; `inputs.native_freeze` separately commits the complete freeze document.
Resource, reservation and recipe commitments must match the claim. Safari also
requires the exact current pin-input result; the intention retains the fingerprint
of that whole parent result. App similarly requires its exact same-target input
result and rechecks that whole parent before and after operation declarations.
The five document commitments are mandatory; `safari_input` and
`application_input` are role-specific and otherwise `null`. This post-sign App
input is kept outside the pre-Agent global recipe to avoid a dependency cycle.
Older six-key operations are not migrated or rewritten. The qualification parent
uses a separately pinned `native-release-ledger-v2.py`; the previous module and
archived supervisors retain their original bytes for legacy interpretation.
A new module name does not authorize replay or adoption of an old intention.

The operation record commits all three plan hashes first. Three separate plan
records then store the complete canonical declarations, each within the existing
16 KiB bound. All inputs are owned and checked before the first write. The call
returns after all four records have synchronized and the current claim, intention
and complete plan set have been rechecked. JSON node, depth and encoded-byte
budgets are enforced before serializing the complete input. An existing or partial operation
always refuses another begin. Write, sync, close or lost-ACK errors do not prove
rollback. `observe_unsigned_operation` resynchronizes records and reports missing
plans, without recreating them or permitting a restart.

These records fix **parent declarations only**. The bounded JSON `request` is
stored without admitting its Docker semantics, approving its image or checking
the effective launch. `plans_complete` describes record completeness; it is not
an execution handle or launch authorization. No container is created and no
unsigned result is committed by these APIs. A real supervisor still must admit
the closed launch policy, retain actual IDs/configurations and FD identities,
stop/remove producers before capture, complete independent verification/export/
reimport, then compare the whole manifest to the same claim and intention before
calling `finish(unsigned)`. A JSON observation cannot replace that live handle.

The local [qualification-parent admission](factory-launch-admission.md) now
checks the actual image/configuration and precreated leaf FDs before each sandbox
start. The current bench tracking remains separate from this durable journal.
The [owned qualification supervisor](factory-owned-operation.md) now connects
actual plans/IDs/spec/removal/capture/reimport to the exact unsigned result in its
local profile. Its context remains unapproved and manufacture synthetic. Neither
an admission summary nor `plans_complete` substitutes for that real invocation;
the production approved-input/genuine-manufacture/native gates remain required.

The [frozen qualification context](qualification-frozen-context.md) is prepared
and captured before the local unsigned builder is created, then consumed unchanged
by its build/verify/reverify stages. Its seven input commitments are available
before that build, but remain unapproved fixture inputs. The whole-operation
journal/handle/finish coupling described above is still required.
