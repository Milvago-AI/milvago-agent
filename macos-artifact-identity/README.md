# Signed macOS artifact inspection

The closed [runtime signing-request projection](../packaging/macos/runtime-release-factory.md)
now consumes the typed Agent/Verifier/Review/Provider build observations through
the actual native inspector CLI. It produces a measured canonical request;
release reservation, source custody and signing authority remain separate.

The library also exposes a distinct Root-only
[installed Agent/Verifier observer](../packaging/macos/installed-binaries.md).
It uses fixed installed paths and Root protection, rather than the factory
APFS read-only mode0600 capture contract below. Its separate opaque result never
converts to a factory observation or running-process/installation authority.
The factory CLI and its existing capture requirements remain unchanged.

This factory tool inspects a standalone signed Agent artifact. It is not an
installed-process authenticator, signer, installer or macOS support activation.
The implementation has separate Agent and code-verifier profiles and a closed
Review bundle profile and a separate network Provider bundle observer. Containing
apps, Safari appex and other roles still require their own signed factory
integration and qualification. Verifier, Review and Provider observations never
supply an Agent identity observation. The Provider contract is documented in
[provider-identity.md](../packaging/macos/provider-identity.md).

Run only inside the offline macOS verification sandbox, with explicit resource
limits, an empty allowlisted environment, read-only tools/inputs and private
bounded scratch. The tool does not provide that sandbox. Never run target
artifact processing directly on the host as a substitute for native qualification.
Linux execution refuses native inspection; portable tests and cross-linking do
not establish a positive macOS signature observation.

## Inputs and custody

The coordinator provides the expected edition, Team, canonical three-field Agent
release, declared full-source reference, source-owned binary name, proxy feature
and one or two architectures. The artifact's expected SHA-256 and length must
come from its actual independent **post-sign** capture. A worker's receipt or a
JSON object containing hashes cannot authenticate that capture or a signing job.

The artifact must be a private mode0600 regular file with one link, owned by the
non-root inspecting UID, on a genuinely read-only APFS filesystem. Every path
component is opened no-follow; writable ancestors and granting ACLs are refused.
Files inside app/framework/appex/xpc/bundle paths are excluded from this Agent-only
interface. The leaf name must match the expected source-owned binary name.
Directory descriptors remain open throughout validation. Metadata, kernel path,
read-only filesystem state and full-file SHA-256 are checked around the calls.

Apple's static-code API reopens paths. Retaining an FD does not turn it into a
validation-by-FD API: the trusted coordinator must prevent concurrent modification
and keep the captured artifact immutable. A returned observation binds bytes and
expected context; it never grants permission to reopen or execute a mutable path.

## Native checks

The native backend checks the exact thin/fat architecture set and bounded slice
geometry. ARM64 requires the base subtype; Intel accepts only base `3` or the
documented `CPU_SUBTYPE_LIB64 | 3`, with matching fat and inner headers. The global
static-code object has no architecture attributes; every slice is then selected,
validated and inspected independently using explicit CPU/subtype attributes.

Static validity is required before signing information is consumed. Checks use
strict validation, restricted symlinks, no network, and the complete Developer ID
requirement with Apple anchor, certificate OIDs, Team and exact Agent identifier.
Unsigned or ad-hoc code, missing hardened runtime and unexpected metadata refuse.
The secured Info dictionary must match all eight source-derived Agent fields;
entitlements must contain exactly the expected application groups.

Each slice must have one bounded embedded `LC_CODE_SIGNATURE`, a valid bounded
SuperBlob structure, a primary CodeDirectory and a CMS BlobWrapper. Duplicate,
overlapping, foreign and wrongly typed slots are refused. The CMS payload is
compared with `kSecCodeInfoCMS`. The complete embedded CodeDirectory is hashed
with its chosen SHA-256 or SHA-384 algorithm, truncated to its 20-byte cdhash, and
compared with the framework's chosen unique hash and flags. A detached signature
from the system database alone cannot satisfy these data-fork checks.

`DigestAlgorithms` and `CdHashes` describe algorithms for **one slice**. They are
not architecture arrays. Their types, lengths, uniqueness and chosen algorithm
must agree. The tool returns one chosen 20-byte cdhash per validated architecture.

A separate `SecTrust` evaluates present local certificate trust with the public
Apple code-signing policy and network disabled; the framework's shared trust object
is not modified. This factory policy does not reproduce historical timestamped
certificate trust. Offline checks do not establish fresh revocation, notarization
or Gatekeeper acceptance. No fallback drops a required control to force success.

## API and CLI

`ExpectedAgent::new` validates bounded coordinator inputs. `inspect` returns a
`SignedAgentObservation` only through the actual macOS backend. Its fields and
constructor are private, without a signature-facts deserializer. `matches` binds
the result to the complete expected context, including captured byte identity.
The result remains an observation, not signing authorization or source provenance.

The CLI reads at most16KiB of JSON from stdin. Its closed request has:

- `schema` (1), `edition` (`community` or `commercial`), `team_id`, `release`;
- `source_sha256`, `binary`, `portable_proxy`;
- `architectures` (`aarch64-apple-darwin`, `x86_64-apple-darwin`), without duplicates;
- `artifact`, `artifact_bytes`, `artifact_sha256` from the trusted capture.

Unknown fields, duplicate fields, images/objects in text fields, malformed types
and invalid profiles refuse. Failure exits2 with `needs_validation`. Success
reports observed bytes and per-architecture cdhashes; source provenance, signer
operation observation, signing authorization, installation, fresh revocation,
notarization and native Agent runtime qualification remain false.

The trusted factory must separately observe genuine signing of its exact captured
build input and bind the signed output to that job before deriving production
Agent pins. An embedded source reference, this tool's JSON, or an externally
supplied signed file cannot replace that correspondence. Real release availability,
unique reservation and native/extension/identity coherence still precede actual
Agent manufacture. This library's independent `0.1.0` version is not an Agent release.

## Unsigned and signed capture correspondence

`ExpectedUnsignedAgent` describes the size and SHA-256 of the coordinator's
independent unsigned build capture. `inspect_build` keeps both captured files
open under the same private read-only APFS policy, verifies their complete hashes
and metadata before and after, and requires the full native signed inspection.
It returns a private `SignedAgentBuildObservation` bound to both expected captures.
The unsigned input must come from the separately verified build transport; an
arbitrary expected hash does not attest to an observed compiler or build job.

This profile accepts one thin ARM64 or Intel64 executable only. It compares every
original byte, permitting just the checked increase of `ncmds`/`sizeofcmds`, a
single final `LC_CODE_SIGNATURE` in previously zero header padding, and the exact
read-only `__LINKEDIT` file/memory growth. The original link-edit segment must end
at EOF, have no sections and have read-only maximum and initial protections. The
signature allocation starts at the original EOF rounded to16bytes, ends at the
new EOF, is bounded to8MiB and has zero alignment padding. Existing signatures,
fat containers, overwritten section data, extra changes and trailing data refuse.

The last segment's original VM size may be unrounded, as in actual LLD output.
It remains unchanged when sufficient; otherwise the new extent rounds to16KiB
for ARM or4KiB for Intel. These are closed factory profiles, not a generic
normalizer for arbitrary signing/stripping/packing tools. Unrecognized changes
require qualification rather than silently relaxing byte correspondence.

The CLI optionally accepts `build_input` containing exactly `artifact`,
`artifact_bytes` and `artifact_sha256`; explicit null, wrong types, duplicate or
extra fields refuse. Only a genuine native positive sets
`build_to_signed_byte_correspondence_verified`. The result reports both capture
identities, with signer operation, source provenance, signing authorization and
installation still false. The portable geometry helper alone cannot create that
result or qualify a cryptographic signature.

Allocation behavior was checked against Apple's
[codesign allocation source](https://github.com/apple-oss-distributions/cctools/blob/main/misc/codesign_allocate.c)
and [signing editor](https://github.com/apple-oss-distributions/Security/blob/main/OSX/libsecurity_codesigning/lib/signerutils.cpp).
The factory must still observe the actual signing handoff; byte correspondence
does not establish who ran a signer, with which trusted inputs, or which sources
produced the unsigned capture.

## Validation scope

Portable tests exercise policy/context binding, malformed request types and ABI,
and execute the actual C architecture and embedded-signature geometry parsers on
bounded synthetic files. Their fake cryptographic blobs and private policy facts
never qualify a real signature. The assigned scratch root is supplied through
`MILVAGO_IDENTITY_TEST_SCRATCH`, with `TMPDIR` beneath it; no host/temp fallback.

Cross-checks compile the actual Security backend against the intact local SDK26.5
and link unsigned ARM/Intel tool executables. These are factory-tool builds,
contain no Agent implementation and are never executed on macOS by the Linux
harness. The harness also exercises the real C delta comparator against each
actual linked Mach-O with synthetic allocation bytes, then requires refusal of a
changed instruction byte. This establishes format/byte-comparison behavior only.
Native valid/invalid Developer ID fixtures, filesystem races, certificate
trust cases and the full macOS15/26 Intel+ARM /27 ARM matrix remain unqualified.

References: [Apple code-signing guide](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html),
[Apple TN2206](https://developer.apple.com/library/archive/technotes/tn2206/_index.html).
The cached SDK's public `SecStaticCode.h`, `SecCode.h`, `SecPolicy.h` and `CSCommon.h`
define the API contract; no private full-cdhash key or unsupported trust-anchor
validity flag is used.

## Sandboxed code-verifier profile

`ExpectedVerifier`, `inspect_verifier`, `ExpectedUnsignedVerifier` and
`inspect_verifier_build` provide a separate typed profile for the fixed executable
`milvago-code-verifier`, identifier `ai.milvago.<edition>.code-verifier` and name
`Milvago Code Verifier`. Its secured Info dictionary has the same eight closed
release/source fields as the Agent. Its sole entitlement is
`com.apple.security.app-sandbox = true`; application groups, network privileges,
get-task-allow and additional entitlements are refused. Agent entitlement rules
are unchanged. The complete Developer ID requirement, immutable snapshot,
architecture, embedded CMS/CodeDirectory and byte-correspondence checks are shared.

The CLI accepts `role: "code-verifier"` only with the exact binary name and
`portable_proxy: false`. Omitting `role` preserves the Agent interface; explicit
null and unknown roles refuse. The result has kind
`offline-signed-verifier-observation` and never grants Agent authority. Code-verifier
observations also leave signer-operation, source provenance, notarization,
installation and native runtime qualification unproven.

The endpoint build script embeds the verifier's own Info section only in that
binary when `portable-proxy` and the existing explicit source-freeze environment
input are present. This does not build, sign or install a release by itself.
Actual signed verifier fixtures and installed App Sandbox behavior still require
native qualification; portable policy/ABI tests and cross-compilation cannot
supply that evidence.

## Closed Review bundle profile

`ExpectedReviewBundle` and `inspect_review_bundle` use a separate native entry
point. They do not relax the standalone profiles' refusal of bundle paths. The
expected object takes the same edition, Team, Agent release, source reference and
architecture set for Review and its verifier. It also takes four independent
post-sign byte captures (`CapturedReviewPart`, size and SHA-256):

- `Contents/Info.plist` (at most64KiB);
- `Contents/MacOS/milvago-macos-review` (at most128MiB);
- `Contents/MacOS/milvago-code-verifier` (at most128MiB);
- `Contents/_CodeSignature/CodeResources` (at most2MiB).

The root leaf must be `Milvago Review.app`. The native observer holds descriptors
for every ancestor and every entry of the closed tree, refuses extra entries,
links, granting ACLs and extended attributes, and rechecks names, inode metadata,
complete file hashes and directory inventories around the native checks. The
private captured directories must be mode0700, leaves mode0600 with one link,
owned by the non-root inspecting user on the same genuinely read-only APFS
filesystem. These are factory capture permissions, not installation permissions.
No writable or non-APFS fallback exists.

The outer code object is opened at the bundle root. Native validation includes
all architectures, strict resource sealing and recursive nested-code checks,
with network access disabled. Review and its sibling verifier additionally use
their separate full Developer ID requirements, embedded CMS/CodeDirectory checks
and local certificate trust checks. Review requires the thirteen source-owned
Info fields and no entitlements (absent or an empty dictionary). CodeVerifier
requires its eight fields and its sole App Sandbox entitlement. Every Review
Mach-O slice must contain an Info section byte-identical to the external plist.

The CLI accepts a distinct `role: "review-bundle"` request with `schema`,
`edition`, `team_id`, `release`, `source_sha256`, `architectures`, `artifact` (the
bundle root) and `review`, `verifier`, `info`, `resource_seal` objects containing
only `bytes` and `sha256`. Agent-only keys and build-input claims are rejected.
The result keeps per-role architecture hashes and all four capture identities
bound together. It has no API returning an Agent observation or admitting
caller-supplied signature facts.

This profile observes a signed capture. It does not observe the signing
operation, attest compiler/source provenance, authorize production pins, install
code or qualify native UI/IPC behavior. Portable fixtures cover the actual closed-tree and
Mach-O Info predicates; cross-compilation does not exercise Security.framework,
APFS immutability, App Sandbox or valid Developer ID signatures. Native positive
and adversarial fixtures, including replaced helpers, resealed bundles and
filesystem races, remain required before release use.

## Review bundle build correspondence

`ExpectedUnsignedReviewBundle` supplies the independent pre-sign captures of
Info.plist, Review and CodeVerifier. `inspect_review_bundle_build` retains both
complete private read-only APFS trees, requires a three-file unsigned bundle and
a four-file signed bundle, and rejects aliased captures. This build profile is
closed to one thin architecture at a time; universal/fat build correspondence
needs a separate qualified manufacturing profile.

Info.plist must be byte-identical. Each executable independently permits only
the existing bounded Mach-O signing-allocation delta; changes to instructions,
metadata or other original bytes are refused. The only additional bundle file
is the expected CodeResources. The observer then runs the complete signed Review
bundle and nested verifier checks and rechecks both inventories, identities and
hashes before closing their descriptors. Any failure, including a close error,
clears the native result. No public Agent observation is returned.

The Review CLI optionally takes `build_input` with exactly `artifact` (the
unsigned bundle root), `review`, `verifier` and `info` captures. Null, duplicate,
extra and mismatched fields refuse. Only a successful native result sets
`build_to_signed_byte_correspondence_verified`. This still leaves compiler/source
provenance, actual signer-job observation, authorization, notarization and native
runtime qualification unproven. The portable multi-file delta tests use synthetic
allocation bytes, not valid cryptographic signatures.

## Network Provider build correspondence

The separate Provider API and CLI can optionally compare a prepared pre-sign
bundle with its complete signed capture. All seven resource payloads are
unchanged, and only the existing bounded thin executable signing delta and added
resource seal are permitted. Neither Provider observation is convertible to Agent
authority. See [the prepared Provider contract](../packaging/macos/provider-identity.md#prepared-build-correspondence)
for inputs, custody and the native/profile/provenance limitations.
# Safari capture scope

The separate `ExpectedSafariBundle` / `inspect_safari_bundle` API and
`safari-bundle` CLI role check the signed appex's closed resources, compiled pins
and Foundation entry binding. They never produce Agent authority or verify the
current Safari binary's source declaration. See the
[internal capture contract](../packaging/macos/safari-identity.md) for exact
inputs, immutable-capture prerequisites and remaining native qualification gates.
The separate `ExpectedUnsignedSafariBundle` / `inspect_safari_bundle_build`
path additionally compares two retained captures before returning a typed signed
observation. This establishes bounded byte correspondence only, not a compiler
or signer operation or source provenance.

The separate `ExpectedApplicationBundle` / `inspect_application_bundle` and
`application-bundle` CLI role observe the complete containing app and its two
fixed nested bundles atomically. The complete-App expectation is thin-only and
requires the independent128-byte Root Agent pin frame (`root_agent_pins` in CLI
JSON). The native retained-FD comparison precedes the opaque observation; the
v2 producer checks the pin against the actually selected Agent. The sorted
child union is not a CPU mapping. They retain the child role boundaries and
never produce Agent or installation authority. See the
[complete application contract](../packaging/macos/application-identity.md).
`ExpectedUnsignedApplicationBundle` / `inspect_application_bundle_build`
add whole-app byte correspondence between two retained captures. Only three
bounded thin signing allocations and three added seals may differ; the result
does not prove a compiler/signer operation or authorize installation.



The separate `inspect_binary_source` API checks only fixed private Root incoming
Agent/Verifier paths under `installation/binary-source`. Its opaque
`BinarySourceObservation` has no conversion to installed or factory observations,
source/signer custody, running-process identity or permission. It requires the
same signed byte/architecture/identity/pin expectations and runtime/library flags,
but Root0:GID0/0700 directories and nonexecutable0600 files. The actual fresh
[service binary installer](../packaging/macos/binary-installation.md) retains
its own descriptors, verifies a fresh signed release and current policy, copies
and checks exact bytes before exclusive publication, and repeats the independent
installed observer afterwards. Factory and installed entry points are unchanged.
No native Apple positive or genuine Agent is implied by portable fixtures.

## Retained Root installed Review

`ExpectedInstalledReview`, `inspect_installed_review` and the opaque retained
`InstalledReviewObservation` provide a distinct Root installed-bundle interface.
The fixed edition path, both signed-release executable identities and exact
strong pinsets are mandatory. The native observer authenticates the whole
resource seal and external/embedded Info correspondence, retains the closed tree
and provides check/revalidate/checked close. Candidate resource hashes only
measure stability. No factory, signer, process, execution or approval authority
converts from this handle. See [the installer contract](../packaging/macos/installed-review.md).
Native execution and signature-positive qualification remain required.

## Private Review bundle source

`ReviewSourceObservation` retains a separate fixed private Root700/600 tree.
`inspect_review_source` repeats both signed-release executable identities/pins
and the whole native signature/resource seal; it never constructs an installed,
factory, signer, process, execution or approval observation. Its four measured
`ReviewSourcePart` values only bind copying of that retained authenticated tree.
`ReviewFile` is a closed four-value identifier and reads are limited to64KiB
with explicit bounded offsets and checks around retained-FD reads. There is no
caller path, exported raw descriptor, deserializer or portable native success.
The [fresh Root producer](../packaging/macos/review-installation.md) keeps the
source private, copies exact bytes into a private stage and repeats actual
installed admission before its private completion/ACK. Native signature-positive
and installation/OS qualification remain required.

## Complete application delivery request (in progress)

`prepare_application_runtime_release` consumes the existing two distinct Agent
build observations, Verifier, Review, standalone Provider and a complete
`SignedApplicationBundleBuildObservation`. It requires exact signed and unsigned
standalone/nested Provider captures and signing facts, both children's exact
observed Agent pin union, common declared context and strong Runtime/Library
Validation flags. The v2 payload adds application and Safari executable identities
and the two-Agent pin union without merging their byte measurements. It uses
`milvago.macos-runtime-release.v2`, preserving the original v1 format and domain.

The actual inspector role `application-runtime-signing-request` accepts a closed
schema2 wrapper with the previous runtime capture request and a complete
application build capture request. Native inspectors run in this process; JSON
cannot supply observations, signer authority, private keys or successful facts.
This creates an opaque signing request, not a signed release or install permit.

The Root reader verifies the distinct signed v2 canonical document and retains
the full envelope in the existing private runtime binding. Its public runtime
projection keeps the existing four-role schema. A different application cannot
replace that private binding merely because the four-role runtime is identical.
Historical signature validity and permission for a fresh publication remain
separate checks. The three composite executables are individually bounded to
64MiB and cumulatively128MiB before any future resource allowance.

`ExpectedInstalledApplication` is a separate operational expectation derived
from that complete v2 release. The incoming and installed observers retain the
83 descendants and their named ancestors, measure all 58 files and recheck the
three independent executable identities, exact strong CDHashes, metadata,
embedded Info, both Agent pins and native whole-bundle seals. Resources remain
measurements of retained files, never independent factory captures.

Incoming inspection uses the fixed private Root700/600 application-source path.
Installed inspection also serves non-Root callers at the fixed edition path in
`/Applications`, requiring Root ownership, the immutable containing directory,
public directories755, resources644 and all three executables755. Only the
immutable root directory of an installed application can also have the
single extended attribute `com.apple.macl`. The reader compares the complete
name list, never reads its value and derives no privileges from its presence.
An extra name, a failed read or a change to the retained metadata fails
validation. All descendants and all private delivery trees still require
an empty list. Installed inspection preserves
the specialized group-writable `/Applications` parent exception. These APIs do
not establish that App Sandbox permits the read or that an OS request succeeds.
Read failures, changed nodes and explicit close errors refuse; descriptor-based
checks do not eliminate native path-reopening races or trusted-Root changes.

The Root installer now consumes these APIs in the fresh 58-file placement path
`install-macos-application-bundle` (portable tests and cross-compilation validated within their scope). A specialized
Root-only Applications parent and private pending-tree admission keep the
factory, incoming, staged and installed predicates distinct. The staging handle
closes before exclusive publication; original release/policy/time guards precede
rename, visibility and the immutable flag. Existing or uncertain state is refused.

The operational expected-input publisher and activation consumer before OS
requests and callbacks are implemented below. The complete delivery chain and
these native paths still require qualification. No native Apple-positive, profile authorization,
source/signer custody, release reservation, genuine Agent/package, complete
installation or supported OS qualification is established by this development.


### Operational activation input (in development)

The same Root placement operation exclusively publishes
`application-runtime.expected` in the edition's public Application Support
folder, after installed admission and private completion. Its strict 438-byte
big-endian v2 frame binds the complete signed release commitment, exact public
runtime SHA-256, installation source digest, service UID/GID, source/Team/release,
thin CPU, two Agent pins, the independently selected Agent pin, and all three
App/Safari/Provider executable identities. The selected pin comes from the verified
v2 release Agent; it is not inferred from the sorted union. The v1 operational
frame is refused. App admission compares the compiled 128-byte section against
these independent context and selected Agent expectations.
It contains expectations under Root filesystem trust, not a signature observation,
private acknowledgement, consent, OS approval, or protection against Root rollback.
A late error may leave the complete publication without a successful caller ACK.

The native retained reader checks the fixed Root/APFS ancestors, single-link
Root0:GID0/0644 leaves, flags, xattrs and deny-only ACLs, exact frame bytes and
runtime hash. The publisher checks the same native context before effects and in
its guards, then uses the actual reader before ACK. Existing generic runtime
readers retain their historical permissions contract. Partial/final names are
never adopted, replaced, repaired or removed by retry.

The actual Objective-C activation consumer reads these inputs and separately
admits the installed composite, compares App/Safari/current incoming Provider
CDHashes, and rechecks before submitting a request and in callbacks. An older
installed system Provider is authenticated separately for replacement. The app
links the actual C inspector implementation; no Rust is implicitly linked.

This implementation is not yet native-qualified. Source/cross-link tests do not
establish AppSandbox access to the external files, Apple signature acceptance,
SystemExtensions/NE approval, APFS race/power-loss behavior or OS/hardware coverage.
The app requires six exact entitlements, including the single Team-prefixed
application group shared with its Provider. The planned lifecycle channel still
requires authentication and native qualification. No Team-only or broad-access
fallback is allowed. Native access denial and uncertain observations must refuse.
