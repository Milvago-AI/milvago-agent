# Measured runtime signing request

`macos-artifact-identity` projects the exact payload consumed by the internal
`prepare-macos-runtime` command from typed prepared-to-signed observations. It
does not sign that payload, reserve a release, authenticate Milvago, authorize
Agent pins or establish source/compiler/signer custody. It is not an installer
or an operational macOS support claim.

`RuntimeReleaseContext::new` accepts an edition, Team, canonical release, declared
source reference, selected architecture and requested expiry. Expiry is the
whole-second uppercase UTC subset `YYYY-MM-DDTHH:MM:SSZ`, with calendar checks,
no fractions, offsets or leap seconds. It does not assert that the deadline is
still fresh. Calendar rules follow [RFC3339 sections5.6–5.7 and AppendixC](https://www.rfc-editor.org/rfc/rfc3339.html#appendix-C);
the Root consumer independently enforces freshness at publication.

`prepare_runtime_release` requires opaque `SignedAgentBuildObservation`,
`SignedVerifierBuildObservation`, `SignedReviewBundleBuildObservation` and
`SignedProviderBundleBuildObservation` values obtained through their native APIs
in the same process. It accepts no deserialized observation or verification
boolean. Review exposes measurements, never a public Agent conversion.

The current global Provider pin input depends on **both** thin Agent builds.
Both ARM and Intel Agents are observed, with distinct architectures, the fixed
edition binary and proxy profile1. All roles bind the same edition, Team,
release and declared source context. The Provider's observed pin set must equal
the exact union of both observed Agent CDHashes, with no missing or extra pin.
This comparison does not authenticate how production pins were authorized.

Each resulting manifest has one selected architecture. Its Agent size, SHA256
and CDHash belong to that one measured file. The other Agent is used only to
check the global pin input. Two thin file CDHashes are never attached to a
single file's size/SHA. To produce both manifests, observe each architecture's
Verifier, Review and Provider as well; universal byte correspondence remains
separate work.

Review's embedded Verifier must match the standalone Verifier's signed size/SHA,
architecture, digest algorithm and CDHash, and its unsigned size/SHA. Distinct
roles and Agent architectures cannot silently share a CodeDirectory hash.
The runtime helper `flow` is the measured Provider executable, not the entire
system-extension bundle. Signatures, resources and unsigned correspondence of
that bundle are still required before its opaque observation can exist.

The projection now retains measured signature flags and requires explicit
`kSecCodeSignatureRuntime | kSecCodeSignatureLibraryValidation` (`0x12000`) for
both Agents, Verifier, Review, its embedded Verifier and Provider. This matches
the existing runtime peer and sandboxed-worker checks. A generic factory capture
can still observe Runtime-only code; that observation cannot produce a runtime
signing request. The authorized signer must produce both options, conventionally
`codesign --options runtime,library`, and the result must pass native inspection.
This requirement does not authorize invoking a signer or manufacture a release.

The private result `RuntimeReleaseSigningRequest` exposes immutable canonical
payload bytes and the exact signing message:
`milvago.macos-runtime-release.v1\0 || payload`. The payload has the existing
Root schema with lexical field order. There is no signing key, envelope signature,
installation UID, path override or authority flag in this API.

## Closed CLI

The existing inspector adds role `runtime-signing-request`, still bounded to16KiB
stdin and no command-line arguments. Top-level fields are exactly `schema:1`,
`role`, `edition`, `team_id`, `release`, `source_sha256`, `architecture`,
`expires_at`, `agents`, `verifier`, `review`, and `provider`.

`agents` has exactly two records, one per architecture. Each has `architecture`,
`artifact`, `executable:{bytes,sha256}`, and a mandatory
`build_input:{artifact,executable:{bytes,sha256}}`. The Verifier has the same
capture fields without an architecture override. Its leaf name is fixed.
Review and Provider use their existing signed/unsigned part fields, without
nested identity, role or path overrides. All `build_input` values are mandatory,
nonnull closed objects. Captures must have distinct, fixed standalone paths.

The command validates every input relation before native inspection, then calls
the real Agent, Verifier, Review and Provider build inspectors. Only their opaque
results feed the projection. An invalid capture never falls back to signed-only
inspection. Linux returns `native_macos_required`, without a synthetic native
positive. Errors retain the existing bounded generic response and do not echo
input values.

Success returns the canonical payload as a string and `signing_message_hex`,
with source provenance, signing authority, observed signer operation, release
reservation, Agent-pin authentication, factory custody, installation, fresh
revocation, notarization and native-runtime qualification all false. This JSON
is transport from the trusted verifier process; a worker-supplied copy of it is
not an observation or authority.

## Local coordination and remaining authority

The local registry's closed `request/runtime-release/<target>` slot depends on
the two signed Agent results, selected Verifier/Review/Provider results and exact
global pins result under the same claim. Its result binds the complete canonical
CLI request output, at most16KiB. An existing intention permits reconciliation,
never automatic rerun. Result digests cannot substitute for the measured
observations, and `finish` still verifies no external provenance. The trusted
coordinator must compare actual captured/reverified objects with those slots
before recording the request. That complete custody/coordinator integration and
global atomic reservation remain required.

A real authorized signer must separately establish the manufacture, source
freeze, recipe, signing operation, complete containing application/Safari,
release reservation and requested expiry before authorizing a signature. The
existing Root-selected-key trust choice remains explicit. No real release is
manufactured or reserved by this command or its portable fixtures.

The package-source document consumed by the server requires the measured digest
of the **entire genuine package**. Executable observations cannot produce it.
There is no package-source request fallback or package authority in this slot.
Native macOS/APFS/Security/profile qualification and the full installer,
activation/update/uninstall/MDM path remain incomplete.

The [accepted unsigned capture transport](unsigned-capture.md) now preserves
accepted bytes and supports complete independent re-verification after export.
It does not yet bind those captures to registry slots or complete factory custody.

The [measured factory recipe](factory-recipe.md) is now enforced by the separate
unsigned build and transport-verification paths when supplied. This is input
content comparison, not an approved recipe or complete factory authority. The
complete bundle assemblers and their independent verifiers also admit the recipe
and propagate its validated digest. Their two-leaf transport remains separate
from the individual-role accepted export. The durable operation/capture/claim-slot
coordinator remains required before registry commits.
