# Accepted unsigned capture transport

This internal API preserves the bytes accepted by an independent unsigned-role
verifier. It does not authorize signing, installation or a release, prove a
compiler's honesty, or establish cryptographic source provenance. All target
verification and fixture processing must run in the bounded offline sandbox.

`verify_capture` in `scripts/verify-macos-native.py` reads the two fixed worker
transport leaves, binds them to the trusted parent's actual post-stop capture
record, and recomputes the complete role phase against frozen inputs and source.
Its `VerifiedUnsignedRoleCapture` result owns immutable bytes and configuration
snapshots. There is no JSON constructor. This API result is not a security
boundary against hostile code in the trusted Python process itself.

The six separate unsigned roles are Agent, code-verifier, Review, network-provider,
containing-app and Safari-extension. Complete assembled Review/application bundles
retain their separate verifiers and are not accepted under another role.
Safari retains its exact compiled Agent-pin input and unauthenticated-pin flags.

## Export and independent re-verification

The result exports exactly `agent.bin`, `resources.json`, and
`accepted.manifest.json` through a caller-retained, non-inheritable private
directory descriptor. Carrier paths remain data; none is opened for extraction.
The manifest commits the canonical complete phase, role, target and hashes of
native/resource freezes, ordered planner input, reservation and original two-leaf
parent capture record. Canonical context hashes do not change the planner's
insertion order: its frozen Safari manifest digest covers pretty-printed bytes.

Exports either create three exclusive nofollow leaves in an empty private root,
or use exactly three precreated empty regular owner-only single-link leaves.
The latter permits a supervisor to expose only these files to the verifier;
its writable host parent directory is never mounted. Nonempty or foreign leaves
are refused. All descriptors, identities, ACLs, permissions and actual written
bytes are checked. The manifest is written last. The fixed30-second API budget
includes owned descriptor closes and final record hashing. The CLI also checks
the external root close and response serialization. The supervisor independently
bounds the entire process and all its descendants.

After creation/write, an error leaves the known files for explicit reconciliation.
There is no cleanup, overwrite or retry. A missing/failed acknowledgment cannot
prove rollback. The CLI's `export_requires_reconciliation` remains true after an
export attempt even if the outer close or response fails; callers must treat a
missing response as inconclusive as well.

The trusted parent must stop and remove the entire verifier sandbox before
capturing these three leaves with the reviewed retained-FD capture primitive.
Its fresh three-leaf transfer record is distinct from the original two-leaf
record committed by the manifest. The manifest is limited to1MiB, each other
leaf to128MiB, and total accepted bytes to256MiB.

`verify_export_capture` (CLI `--input-format accepted-export`) binds all three
bytes to that fresh parent record, recomputes the original two-leaf record,
executes the full role/source/resource verification again, rebuilds the entire
canonical manifest and requires byte equality. It does not accept a verification
tag, JSON observation, role override or reported digest instead of those checks.
The resulting owned bytes may be exported again without reopening the original
worker paths. The historical `verify` API and default two-leaf CLI input remain
compatible.

## Evidence scope and remaining coordination

The private qualification harness has an explicit three-sandbox flow: benign
worker fixture, independent verifier/exporter, then readonly export re-verifier.
Each target's exact handle is stopped and removed before the next target starts;
only bounded fixed opaque leaves cross the sandbox boundary. This is a local
transfer check, not manufacture of a genuine Agent or a real release reservation.

The complete trusted coordinator still must bind these captures to its immutable
recipe, frozen source, exact operation identity and registry claim/slot before
calling `finish(unsigned)`. This API alone does not perform that step. Signed
observations, native macOS/Security/profile checks, authorized pins, global release
reservation, actual signer custody, notarization and the installed lifecycle
remain required. There is no installable macOS support claim from this transport.

The optional [measured factory recipe](factory-recipe.md) binds the declared
source/resource context and compares all five real RO tool trees before and
after build/verification. Its digest is part of the phase and accepted manifest.
Expected hashes still require independent approval; neither a JSON recipe nor
a successful content comparison establishes supervisor or signing authority.
