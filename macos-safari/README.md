# Safari native producer

This library contains the real macOS `NSExtensionRequestHandling` class
`MLVSafariRequestHandler`. Safari native messaging reaches this app extension,
which forwards one bounded JSON request to the installed browser Agent through
`macos-browser-ipc`. No proxy, SYSTEM broker or host socket fallback is used.

The package builder must embed `MILVAGO_SAFARI_ROLE_PINS_JSON` at compilation:
schema 1, edition (`community` or `commercial`), matching agent release, the
10-character Apple Team ID and one to four exact lowercase Agent CD hashes.
The `commercial` feature selects only the commercial signing namespace.
The build stores these exact bytes in the read-only Mach-O section
`__TEXT,__mlv_spins`, and runtime parsing reads that same static. The unsigned
verifier can compare it with an independent expected input. Missing or invalid
pins refuse every RPC. Requirements and service names never
come from browser messages, managed storage or a writable resource file.

The native producer requires its own executable below one exact containing app:
`/Applications/Milvago Community.app` or `/Applications/Milvago Enterprise.app`,
followed by `/Contents/PlugIns/Milvago Safari.appex/Contents/MacOS/milvago-safari-extension`.
The app must be root-owned, non-writable by group/others, on APFS with ownership
enabled, and carry `UF_IMMUTABLE`. A specialized retained-directory guard accepts
group write only on the exact `/Applications` parent without fixing its GID or
exact mode; it does not relax the
Agent's general protected-directory policy. The complete app tree excludes
symlinks, foreign devices, non-root owners and extended allow ACLs. The current
bounded tree profile permits at most 4,096 nodes, depth 32, 64 MiB per file and
128 MiB total. Signature checks retain and recheck the outer app and the appex.
The producer also checks dynamic Developer ID identity, hardened runtime,
matching release and sealed appex resources. A copied or legacy-path app refuses.
The Agent independently pins the producer's actual signed code hashes.

A matching compiled pin section proves input-to-binary consistency only. The
unsigned inspector never authenticates its pins or authorizes publication. A
production coordinator must derive them from the actual signed Agent and bind
their digest to the complete build reservation before producing a release;
different pin sets must never reuse one reserved artifact identity.

This is a stable-installation guard, not an installer. Updates must stop
consumers before releasing the old immutable app and journal a root-owned
publication/reconciliation transaction. See
[application location contract](../packaging/macos/application-location.md).
No native APFS, installer, System Extension or MDM lifecycle has been qualified.

The original eight-second deadline starts before initialization, input walking
or queueing. Eight owners per process may remain active; a timed-out worker
retains its slot until it drains. These slots bound producer owners and workers,
not necessarily Foundation objects retained internally after XPC invalidation. Foundation input is bounded before JSON
serialization, and frames and replies are limited to 128 KiB. A handle has one
RPC attempt and never retries an ambiguous durable event.

The app extension links the Rust static library with `-ObjC`, the standard Apple
app-extension entry point and Foundation, SafariServices, Security and libproc.
Bundle and entitlement templates, the containing app entry and its four
translations are under `packaging/macos/`. The containing app identifier is
`ai.milvago.<edition>`, so the extension role is a child of its identifier.
Only the dedicated App Group is requested; no network or file-access exception.

Agent artifacts must be signed first. Compile this producer with their verified
pins, sign its bundle, then derive the Agent's protected browser authority profile
from the resulting producer hashes. Follow the repository's release consistency
checks before manufacturing any package. No native package has been qualified.

The native verifier checks the manifest and all 33 extension assets in order.
The persistent background starts in `safari-entry.js`. The page guard stays
separate from the isolated content scripts and the privileged background.
`extension/safari-package.js` projects an edition's source manifest into a
macOS-only Safari manifest and declares the closed resource inventory. It does not
write or sign a package. Do not use the Chromium build output as Safari resources.

This source profile uses Manifest V2 with a persistent module background page:
[Apple recommends persistence on macOS when using webRequest](https://developer.apple.com/documentation/safariservices/optimizing-your-web-extension-for-safari),
and [WebKit rejects persistence with Manifest V3](https://github.com/WebKit/WebKit/blob/main/Source/WebKit/UIProcess/Extensions/WebExtension.cpp).
The native path observes requests without their bodies; it never requests
`webRequestBlocking`. Content observations cannot authorize an inspection,
submission, broker approval or applied control report. The popup reports those
unavailable controls separately from receipt of a local policy.

The manifest caller must supply the frozen release and a qualified minimum Safari
version. The helper's 16.4 module floor is only an API syntax constraint, not proof
that Safari provides the required document identity, frame, permission or DNR APIs.
The passive generic DOM collector also needs real provider-specific qualification:
unavailable stable identities, ambiguous exchanges and editable content are refused.
Its simulated DOM tests do not qualify selectors, attachments or all providers.

The resource assembly described below exists. The installed context, native build,
signing and installation still need integration and qualification. No Safari/XPC/App Sandbox/signing runtime qualification,
browser DLP custody or operational macOS support is claimed by source tests or a
cross-check. Rust buffers are wiped on release; immutable Foundation and serialization
copies are not guaranteed to be erased.

## Agent build metadata

The shared `packaging/macos/agent-info.rs` helper supports an explicit macOS build
reference in `MILVAGO_MACOS_SOURCE_FREEZE_SHA256`. The root Agent build script
embeds a closed Info dictionary into `__TEXT,__info_plist` of its named Agent
executable only. A library consumer must emit its own binary link argument from
its own build script; a dependency's argument does not seal the consumer binary.

The dictionary binds the edition's Agent identifier, executable name, matching
Agent/extension release and the source reference. Releases use three canonical
numeric fields; a library's independent `0.1.0` version must not replace the Agent
release. Malformed references and inconsistent versions refuse the requested
metadata build. Ordinary builds without the variable omit this metadata; a release
coordinator must refuse that omission. The metadata option requires a Clang-compatible
link driver, a private Cargo `OUT_DIR` and the repository's isolated build sandbox.

Set the reference only from the complete frozen release after the real version
reservation checks. The embedded value is **declarative, not an attestation**:
it cannot prove that the executable was compiled from those sources. Independently
verify the constructed output, its actual code signature, Team, role, release,
hardening and per-architecture hashes before deriving any Agent or producer pins.
No metadata helper, unsigned Info section or caller-supplied hash replaces that
chain. This does not complete the native builder or activate macOS support.

The helper's Rust tests exercise malformed fields and version/identity confusion.
`scripts/check-agent-info-fixture.py` inspects bounded, unsigned synthetic Mach-O
fixtures from the actual build scripts. It checks the primary binary's exact
dictionary and absence of that section from a second binary. The isolated harness
also verifies unchanged-build reuse, reference changes, removal and refused inputs.
These benign empty-main fixtures contain no Agent implementation and are destroyed
with the scratch space. They do not validate an installed Agent or signed provenance.

## Unsigned Agent build worker

`scripts/build-macos-native.py` implements the unsigned Agent phase inside the
outer offline OS build sandbox. It consumes a complete read-only repository
snapshot and the **captured bytes** returned by `verify_stage`. Removing or changing
the original resource stage after capture cannot change the candidate's resources.
The containing app and appex in this phase contain resources only; their executable
builds still require pins derived from a genuinely verified signed Agent.

The complete-source freeze has exactly `schema: 1`, `edition`, `release`, `files`
and `source_sha256`. The file map enumerates every regular source file, including
the worker, native profile and metadata helper. SHA-256 covers the UTF-8 canonical
JSON of the first four fields, prefixed by `milvago-macos-source-v1` and a NUL byte.
The resource freeze's `source_freeze_sha256` must equal that digest. Both freezes
must agree on every resource input's actual bytes and on the release and edition.
Additional files, empty directories, Unicode/case aliases, links and special
files are refused. Bounds are 2,000 source files, 8 MiB per file and 128 MiB total.

The source-owned `packaging/macos/native-build-profile.json` selects its resource
root, Agent Cargo manifest, actual binary and features. It is included in the
source freeze; these values cannot be replaced with arbitrary CLI compiler flags.
The current worker uses the explicit Linux ARM64 cross-toolchain profile with the
intact SDK26.5, fixed read-only compiler/registry/sysroot locations, empty compiler
environment, `--offline --locked`, deployment15.0 and disabled automatic ad-hoc
signing. The outer coordinator must pin and verify those tools and enforce all OS
resource, network and filesystem limits; the worker is not a sandbox itself.

Run only inside that sandbox, after real release availability/reservation checks
when manufacturing an actual Agent. Supply `--source` (whole repository root),
`--native-freeze`, `--resource-freeze`, `--plan`, `--reservation`, `--resource-stage`,
`--output-parent` (private scratch) and `--target` (`aarch64-apple-darwin` or
`x86_64-apple-darwin`). Run the worker from inside that same frozen snapshot.
Optional `--work-parent` separates disposable compiler work from the candidate;
both parents must be private. Optional `--stage-nonce` is a coordinator-selected
32-character lowercase hexadecimal nonce, enabling a fixed path allowlist before
execution. It does not reserve a release or allow an existing stage to be reused.
Preserve the actual planner manifest key order: its declared digest covers the
pretty-printed output bytes, not a re-sorted representation of the plan.

The worker builds the named Agent, captures its bounded Cargo output through
no-follow descriptors and writes an independent `nlink == 1` candidate. Cargo's
own internal debug/deps or release/deps aliases may be hardlinked. The candidate
has exact captured resources, an unsigned executable, closed Agent signing-input
groups and `UNSIGNED_AGENT_PHASE.json`. Inspection checks real Mach-O architecture,
version/SDK, metadata in the actual `__TEXT` segment, entry in executable `__text`,
system imports and `/usr/lib/dyld`. Unexpected loader commands, environment, rpaths,
signatures, section overlaps, missing or extra candidate paths are refused.

`unsigned_agent_phase_built` means only this unsigned phase finished. All signing,
installation, signed-source provenance and global-version availability flags stay
false. Any error after an attempted staging-directory creation returns exit3,
`needs_validation` and the known candidate path. A partial directory, lost output
or worker receipt cannot authorize signing, installation or an automatic retry.

The trusted coordinator must stop the **entire** build sandbox before independently
capturing and verifying allowlisted candidate files through retained directory
descriptors. Build descendants that escape their process group remain inside that
sandbox; worker group cleanup alone is insufficient. Persisted artifacts require
OS-enforced bounds for every host-writable object. Never expose signing
keys/keychains to target-controlled Cargo build scripts. Only after a trusted
signer has processed the exact independently captured Agent, and its actual
signature/Team/role/version/hardening/hashes are verified, may producer pins be
derived. No caller hash or declarative source reference replaces that chain.

Optional `--export-root` transports the exact Agent and resource bytes already
captured in memory. The coordinator precreates only `agent.bin` and
`resources.json`, empty regular files with one link, mode0600 and the worker's UID.
It exposes these individual leaves to the sandbox, with a private mode0700 parent
inside the sandbox; the host parent directory is never writable by target code.
The worker validates both files before writing, preserves their identities, and
checks complete writes and synchronization. Agent size is limited to128MiB;
resource inputs to2MiB each and64MiB total, and their encoded carrier to128MiB.
Errors after writing require reconciliation of partial transport files.

`resources.json` is an untrusted opaque carrier, containing base64 resource bytes,
signing inputs and the unsigned receipt. Decode and verify it only in a subsequent
isolated verifier; never extract or execute it on the host. No carrier or receipt
attests the build or authorizes signing. Host transfer captures only bounded bytes
after the whole sandbox is removed.

`scripts/macos-build-capture.py` provides the independent coordinator FD capture.
The coordinator retains private source/destination root descriptors and fixes the
path/size allowlist before the build. It supplies a trusted live termination check;
worker JSON, booleans and receipts cannot supply that authority. Paths, links,
types, owners, modes, ACLs, identities and bounds are checked through no-follow
descriptors. Destination leaves are exclusive independent mode0600 files; source
permissions and extended attributes are not copied. Failure after destination
creation raises `CaptureIncomplete`. A coordinator importing this primitive must
pin its independently reviewed bytes; copying arbitrary repository code does not
make it trusted host code.

The local fixture harness confines compiler work to tmpfs and exposes just the two
precreated host leaves. A hard192MiB file-size limit bounds their logical contents.
An additional ARM64 seccomp filter, stacked on Docker's filter before target code,
refuses preallocation, allocation/clone ioctls, xattr writes, asynchronous writes
and unreviewed new syscalls. A file-size limit alone is insufficient: allocation
beyond EOF can bypass that logical bound. These controls do not establish an exact
filesystem quota for host metadata, journal, COW or snapshots. The experimental
APFS quota mount is not qualified with the current Docker file-sharing backend.
The harness deletes all unsigned fixture files and retains only bounded JSON.

## Isolated unsigned transport verification

`scripts/verify-macos-native.py` runs in a fresh offline Linux OS sandbox. The
coordinator supplies the complete read-only frozen source, native/resource freezes,
actual planner output, reservation and its own **post-stop FD capture record**.
Expose the independently captured `agent.bin` and `resources.json` read-only; keep
the coordinator's capture record separate from worker files and reports. The
record binds exact byte counts and hashes, not source provenance or signing rights.
Run the verifier from that same frozen source snapshot, using isolated Python.
Its CLI takes `--source`, `--native-freeze`, `--resource-freeze`, `--plan`,
`--reservation`, `--transport-root`, `--target` and `--capture-record` (for example,
`/inputs/capture-record.json` in the sandbox).

The verifier captures only the two known regular leaves through private no-follow
FDs, checking owners, mode0600, single links, ACLs, identities, bounds and exact
inventory. It compares their bytes with the separate capture record before
interpreting them. It inspects the unsigned Agent architecture, loader, SDK and
exact Info metadata, recomputes resources from frozen inputs, and reconstructs
Agent entitlements and the complete expected unsigned receipt. The carrier must
have the exact expected keyset, canonical JSON and canonical base64. Carrier paths
are never opened or extracted. The API returns independent immutable byte values;
removing the transport directory afterward cannot change the returned bytes.

`unsigned_transport_consistent` is a consistency result. All signature,
source-provenance, installation, global release availability and signing-authorization
flags remain false. A caller controlling both files and claimed hashes cannot
establish trust by presenting this JSON. The trusted coordinator must provide the
actual capture record and reviewed verifier, then independently observe genuine
signing and inspect the resulting signed code. This step does not prove compilation
from the declared source, qualify a native Mac, or replace a real release reservation.

The local fixture chain removes the entire build container before parent FD
capture, then starts a **different** sandbox with only read-only captured inputs.
`scripts/check-macos-transport-fixture.py` exercises the actual verification API
there. Both containers must exit and be removed before their temporary files are
discarded. Tests inside a still-running build sandbox alone do not prove this
post-stop chain. All fixture binaries contain only empty main functions; no real
Agent, signed package or native installation is manufactured by these tests.

`scripts/test-build-macos-native.py` exercises the real worker/Cargo/Clang/linker
and actual resource planner on benign empty-main synthetic source replicas. It
tests API and CLI output, removal of the resource stage during compilation, exact
source/candidate inventories, bad profiles with valid resource stages, standalone
hardlinks, special files, bounded subprocess cleanup and malformed Mach-O commands.
The CLI exercises the actual byte exporter. Export and independent-capture tests
include malformed types, traversal, aliases, links, unsafe leaves, partial writes,
lost termination checks and failures after actual FD closure.
`scripts/test-verify-macos-native.py` additionally exercises record substitution,
malformed schema/images, duplicate or noncanonical JSON, base64 pad aliases, wrong
resources/receipts/entitlements, architecture and source-reference mutations, unsafe
files, partial FD errors and immutable-byte custody after directory removal.
It does not fabricate or qualify the actual Agent, a real release or a signed Mac
package. Full Agent linking after real version reservation, trusted artifact
transfer/signing, producer/app integration and native installation remain due.

## Resource assembly

`scripts/plan-safari-resources.mjs` projects bounded JSON input through the actual
Safari manifest factory. It accepts only `base` (the frozen source manifest) and
`options` (`version`, `minimumSafariVersion`). It emits the manifest and the closed
asset list; it neither reads arbitrary input paths nor writes a bundle.

`scripts/assemble-safari-resources.py` consumes that plan and a read-only agent
snapshot. Run both tools inside the offline OS build sandbox with a read-only
toolchain and private, bounded scratch space. Python isolated mode is mandatory:

```sh
node scripts/plan-safari-resources.mjs < plan-input.json > plan.json
python3 -I -B scripts/assemble-safari-resources.py \
  --source /sources/frozen-agent \
  --output-parent /scratch/private-stage \
  --freeze /sources/receipts/safari-freeze.json \
  --plan /scratch/plan.json \
  --reservation /sources/receipts/release-reservation.json
```

The freeze record is a closed schema-1 object containing `edition`, `release`,
`minimum_safari_version`, `team_id`, `source_freeze_sha256`, `manifest_sha256`, and
`files`. The file map must contain exactly the assembler's `SOURCE_FILES`, each
with its lowercase SHA-256. The manifest digest covers UTF-8 JSON with two-space
indentation and one final newline. The full-release source digest is an external
reference; this resource tool does not verify the complete native build graph.

The separate reservation record contains `schema: 1`, matching `edition`,
`release`, `source_freeze_sha256`, a UUIDv4 `reservation_id`, and `resources_sha256`.
The last value is SHA-256 of `milvago-safari-resources-v1`, a NUL byte and the
canonical freeze JSON (UTF-8, sorted keys, no optional whitespace). This is a
content binding to a reservation supplied by the release coordinator. It is not
proof that installed, published or other-session versions were checked. The
coordinator must perform those checks before supplying the record.

The source profile fixes the edition and previous release. The assembler refuses
that release and earlier versions. Root Cargo, extension package and source
manifest versions must all equal the reserved new release; an option cannot
relabel old sources. The native library's separate `0.1.0` package version is not
the agent release. The app and appex Info.plist versions and their identifiers are
derived from the same values, with closed entitlement schemas and four locales.

Source files are captured once through no-follow directory-relative descriptors,
with regular-file, link-count, metadata, size and hash checks. The stage parent
and its ancestors require trusted ownership, private or sticky-safe permissions
and no granting extended ACL. The output is a newly created nonce child; no
existing child is replaced. Resource bytes are checked again before publication.

The receipt `RESOURCE_ASSEMBLY_COMPLETE.json` is linked exclusively from a complete,
synchronized temporary file after the resource directories are synchronized.
Any failure after a publication attempt, including a late close error, returns
`needs_validation`/exit 3 with the stage path and rollback information. Do not
retry, delete or consume that child blindly. Reconcile the known child against
the frozen inputs and reservation. A filename alone, a lost CLI acknowledgement
or a receipt copied from another build is not an acceptance proof. No POSIX
protocol can guarantee a returned result and crash durability atomically.

To reconcile one known child after exit 3 or a lost acknowledgement, supply the
same frozen inputs and reservation with `--verify-stage` instead of
`--output-parent`:

```sh
python3 -I -B scripts/assemble-safari-resources.py \
  --source /sources/frozen-agent \
  --verify-stage /scratch/private-stage/safari-resources-community-RELEASE-NONCE \
  --freeze /sources/receipts/safari-freeze.json \
  --plan /scratch/plan.json \
  --reservation /sources/receipts/release-reservation.json
```

Use the actual returned edition/release/32-hex nonce child, not the placeholders
above. The verifier never scans for a candidate or repairs a partial child. It
reconstructs the exact expected resources and canonical receipt from the read-only
source. It captures every output through no-follow descriptors, verifies trusted
ownership, private directories, file modes and ACLs, rejects additional files or
directories (including empty directories), and checks metadata for replacement.
A matching hash inventory written by the stage itself is insufficient.

The CLI's `resources_verified` result is a point-in-time observation, not a
persistent authorization to reopen the path. A native build consumer must call
`verify_stage`, use its returned captured `bytes`, and never reload resource files
from that mutable stage. All four unverified flags remain false. This verifies
resource correspondence only; no native source graph, code signature, global
release availability, installation or crash-durability proof is added.

Successful output includes app/appex Info and resources plus signing-input
entitlements. It contains **no executable or signature**, and its receipt states
`installable: false`, `signed: false`, `native_verified: false` and
`global_release_availability_verified: false`. Compile, pin and sign the native
roles from the same full frozen release, verify the actual final bundle and
installation, then perform the native qualification. The resource stage must
never be installed as an agent package.

`scripts/test-safari-resources.py` uses synthetic resource-only fixtures, the real
Node manifest factory and the descriptor-based assembler inside the offline
sandbox. Fault injection covers late receipt writes, syncs, link/interrupt and
close errors. Darwin ACL tests mock the API contract; they do not qualify APFS,
App Sandbox, signing, browser loading or any native Safari behavior.

## Page control in native macOS builds

The native macOS profile in `packaging/macos/native-build-profile.json` enables
`safari-page-control` by default. The release builder adds `hybrid-channel` when
channel inputs are supplied. Safari can keep a supported site open under DLP
control only with both features. Without either feature the site stays closed.
Safari still requires extension activation and site access. The standalone
network trial is excluded from the native profile.

- `capture.js` holds, masks, asks for confirmation and controls pastes, as elsewhere.
- `safari-page-guard.js` runs in the page's own world. It holds `fetch`, `XMLHttpRequest`
  and beacons until `safari-control-background.js` has compared them with the approved text,
  using the decision shared with the other browsers.
- The Agent decides through the managed browser broker (`answer_safari`), under the uid
  written by the authenticated native channel.

This is weaker than `webRequestBlocking`, and `request_custody` stays `false`. Workers,
service workers, embedded frames, form navigations and WebSocket messages escape the
guard, and a hostile page can defeat it. A site with a model rule stays closed.
In this build the Agent accepts a blocked send reported by the Safari extension, as it
does for the other browsers: it is that extension's statement, not a network proof.
A crash between a recorded send and its acknowledgement may record it twice.
