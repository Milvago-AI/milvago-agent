# Installed Agent and Verifier preflight

This is an internal implementation contract. Native macOS qualification and
complete signed installation remain incomplete.

The actual `prepare-macos-service-jobs` path now inspects the two executables it
needs before creating its private intention: the edition Agent and
`milvago-code-verifier`. Paths are compiled under
`/Library/Application Support/Milvago/<edition>/bin`; Enterprise uses the actual
`milvago-commercial-bridge`, never the adjacent endpoint binary. No caller path,
binary name, identity override or verification boolean enters this operation.

The retained runtime Binding supplies the complete verified Ed25519 release
request. Expected file lengths, SHA-256, architecture set, declared source,
Team, release and preferred CDHashes come from that request. The same existing
Root-selected release key must match provisioning. This bootstrap key choice
does not independently authenticate Milvago. Historical release expiry is not
renewed or treated as current policy; current signed policy and the original
operation deadline still govern preparation. The private job source stamp now
also binds the complete release-request commitment.

The new installed observer is separate from the factory observer. Root-only
installed files are regular, single-link, Root0:GID0/0755, at fixed paths with
protected no-follow ancestors and deny-only ACLs. The Root integration also
requires the bin directory to be Root0:GID0/0755 and retains its descriptor and
both file descriptors. Length and streaming SHA-256, metadata and named nodes
are checked before and after inspection; all Source guards check those retained
nodes again. Read buffers are64KiB and files are bounded to128MiB each.

The shared native signing engine validates the exact Mach-O architecture set,
embedded CodeDirectories and CMS, Apple Developer ID requirement, Team,
identifier, secured Info fields including the declared source, role entitlements,
and local certificate trust without network fetching. Each architecture's
preferred strong digest must match the exact declared pin set. Installed
admission additionally requires hardened runtime and library-validation flags,
and rejects ad-hoc code. All slices are inspected explicitly; an algorithm list
for one slice is never mistaken for an architecture list.

After publication, the native and full-byte checks repeat. A final public job
reader must still match this invocation's exact publication. Descriptors close
with checked results before the enrolled Source closes and its original budget
is acknowledged. A failure after directory publication preserves the published
data and refuses success; it does not authorize loading or promise rollback.

`InstalledBinaryObservation` has no public constructor or deserializer and
never converts to `SignedAgentObservation`, a build observation, signer custody,
process identity or execution permission. Existing factory inspection still
requires nonroot mode0600 files on genuinely read-only APFS. Its functions are
not relaxed for installed paths. Linux native calls return unavailable. Test-only
Root fixtures explicitly substitute the native inspector while exercising real
protected filesystem/hash checks on dummy bytes; they never establish native
signature success or create a genuine Agent release.

Installed paths rely on trusted Root and serialized installation. Apple Security
reopens paths, and observations cannot make a writable filesystem immutable or
prevent trusted Root from changing code later. Supervision and deadline checks
cannot guarantee cancellation of every blocking kernel/Native call. Present
offline trust does not establish fresh online revocation, historical timestamp
validity or notarization. Other bundle roles, complete artifact/source/signer
custody, hardware/OS compatibility, native launchd loading/recovery and
qualification, account creation, update/uninstall/MDM and the full native matrix
remain required. Scoped tests and
reviews do not guarantee the absence of every vulnerability.

Apple documents [static validation and its concurrency limits](https://developer.apple.com/documentation/security/secstaticcodecheckvalidity(_:_:_:))
and [static objects, including unsigned inputs](https://developer.apple.com/documentation/security/secstaticcodecreatewithpath(_:_:_:)).
Its [CDHash-array contract](https://developer.apple.com/documentation/security/kseccodeinfocdhashes)
describes digest algorithms within one slice, not a list of architectures.

Historical validation before discovery-file publication:712 Rust cases,70 separate Python plan cases,120 additional
closed CLI-process checks and13 actual-entry compile graphs over25 profiles.
The core contributes312 Rust cases, including22 Root job/artifact cases per
edition; the inspector library contributes200 cases per edition. Each source
scope retains its own fingerprint. One current Community inspector receipt and
one current MacARM compile receipt were verified and reused without replay;
no report was relabeled under a new source. The original flags regression
observed154 passes and one failing runtime-request case before its fix; Cargo
stopped before the remaining CLI tests. That failure and an earlier22-case
core epoch are excluded from the final712. Tests use bounded offline Linux
sandboxes; cross-checks use SDK26.5/min15 for Mac ARM/Intel, plus Windows/Linux.
No positive Apple signature, native installation or operational Mac Agent is
established by these results.

The actual [native discovery-file publisher](service-launchd.md) also reuses this
preflight and retained descriptors. It repeats native/full-byte checks around
its complete publication witness and checks artifact metadata after every final
observer before proceeding. Its invocation installs job data, without invoking
launchctl or granting independent execution/signing authority.


The separate [fresh code-placement operation](binary-installation.md) now supplies
the two protected files from fixed private package inputs. It requires fresh
release authorization for its effects; this installed observer continues to
accept correctly retained historical release provenance. Native source and
installed results remain distinct, and the job paths repeat their own preflight.
