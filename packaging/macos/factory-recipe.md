# Measured factory recipe inputs

The optional `--factory-recipe` path in the unsigned build and independent
transport verifier admits a closed global recipe for one frozen source/resource
context. It compares actual tool-tree contents to expected digests. It does not
approve those expectations, reserve a version, authorize signing, prove source or
compiler faithfulness, or provide an installable macOS agent.

The recipe is external to the source freeze. It binds edition/release/Team,
`source_sha256`, hashes of the complete native/resource freezes, ordered planner
input, reservation and source build profile, and eight implementation hashes.
`inputs.native_freeze` is a hash of the entire freeze DOCUMENT; it cannot replace
`source_sha256`, which is the source-inventory identity. Canonical input hashes
do not change the order of the frozen Safari manifest's pretty-printed bytes.

Targets and six separate unsigned role names are closed lists. Operation nonces,
container IDs and compiled Safari Agent pins are absent from this global recipe.
The recipe records the existing global pin dependency, avoiding a cycle through
future signed Agent outputs. A complete real release still needs one complete
frozen source context across all its operations.

Expected records for `/clang`, `/apple-sdk`, `/registry`, `/cross-sysroot` and
`/usr/local/rustup` are mandatory. Production expectations must be approved
independently. `admit` never replaces a mismatch with current mount hashes.
`describe` constructs declarations and confers no approval or authority.

Each readonly tree commits relative paths/types, regular-file sizes, bytes/SHA
and modes, directories and confined SDK link targets. The reader uses directory
FDs, nofollow/nonblocking file opens, before/after descriptor/name metadata and a
second closed namespace pass. RO flags are checked on every directory and file
FD in both passes: a RO root alone does not exclude a RW child mount. Links are
resolved against the captured namespace, processing `..` after preceding links;
escapes and cycles refuse. Nothing is extracted or executed by this measurement.

Bounds are200000 entries per tree,512MiB per regular file,8GiB aggregate expected
tool bytes and120seconds per tree, with checks during link resolution and after
closes/final hashing. The outer process/sandbox limits also apply and may stop
an operation before a larger per-tree allowance is exhausted. A successful
measurement is not evidence against hostile host modification and restoration
between observations.

Build admission occurs before candidate creation or compiler commands. Tool
contents are checked again before the phase receipt/export. Independent
verification compares them before inspecting the phase and again before
returning accepted bytes. The validated canonical recipe SHA is part of the
phase receipt, summary and complete accepted manifest; reimport recomputes it.
A recipe-bearing carrier is refused by the historical no-recipe path. The
historical API remains available; a future real factory coordinator must require
its exact expected recipe digest before committing an unsigned registry result.

Complete [Review](review-assembly.md) and [application](application-assembly.md)
assemblers and their separate verifiers also accept `--factory-recipe`. Each
consumed phase is actually verified with that recipe, and the complete receipt
and summary carry the same admitted digest. The independent bundle verifier
reconstructs all phase and assembly bytes, then rechecks source and actual tools.
Recipe-bearing bundles refuse the historical no-recipe path. Their two-leaf
transport remains separate from the individual-role accepted three-leaf export.

The immutable result has no JSON constructor. Python object privacy does not
protect against hostile code inside the trusted process itself. The immutable
compiler image reference is a supervisor requirement: the worker's JSON and RO
checks do not prove the effective image ID, launch/mount specification, executor
identity, reservation, Apple identity or signing operation.

Qualification uses explicitly unapproved expectations measured from the current
local mounts, benign empty-main9.99.1 role fixtures, and the existing actual
App/Safari sources where selected. Per-role reduced source freezes differ; these
fixtures do not establish one genuine complete all-role release. The parent
keeps registry state outside workers. Actual image/launch/operation custody and
recipe approval remain required before the complete registry coordinator can
record an unsigned result. Native macOS, APFS failures, signature/notarization,
installer/update/uninstall/MDM and the original OS matrix remain unqualified.

The local [qualification-parent launch admission](factory-launch-admission.md)
now checks actual Engine/image/configuration observations and retained writable
leaf FDs before each start. This is a scoped bench result. Its pending records
are not the durable operation/capture/claim-slot coordinator, and its observation
summaries do not approve recipe expectations or grant registry authority.

## Firefox package checks

The offline Linux worker verifies the Mozilla production signatures before
embedding an XPI. It requires the five AMO metadata files, the detached
PKCS7 signature and a single ES256 COSE signature. Both certificate chains
must terminate at the public AMO root embedded in
`scripts/macos-firefox-signature.py`. Each signer must identify the edition's
expected add-on. Both manifests must cover the exact uncompressed file bytes
with SHA-256, including the original serialization of `manifest.json`.
A valid archive must also match the frozen source tree and release metadata.

A new recipe must include the verifier's hash. Review changes in the
[Mozilla trust anchor](https://github.com/mozilla-firefox/firefox/blob/main/security/manager/ssl/addons-public.pem),
certificate subject format, signing algorithms or signed metadata layout
before accepting a new profile. Verification uses the build clock and pinned
root offline. It cannot determine live revocation status or establish that a
particular Firefox release accepts the add-on. Test installation, native
messaging and update recovery in a real browser before release.
