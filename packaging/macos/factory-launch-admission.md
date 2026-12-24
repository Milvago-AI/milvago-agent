# Qualification-parent launch admission

The current local qualification parent checks the actual Docker configuration
before every producing, verifying and reverifying sandbox starts. This is tested
parent infrastructure, not a released portable factory or macOS runtime support.
It does not approve a recipe, reserve a release or authorize signing or delivery.

The parent loads the reviewed admission helper from a retained, no-follow file
descriptor, checks its bounded bytes and pinned SHA, then compiles those exact
bytes. This helper imports no project modules. Only reviewed parent infrastructure
and the pinned post-stop capture primitive run on the host; target builds, tests
and artifacts remain inside bounded offline OS sandboxes.

The observed profile is fixed to the qualified local Engine/API, Linux ARM64
compiler image ID and immutable reference. Engine version, image configuration
and architecture must match; expectations are never regenerated from a response
to make it pass. The complete container Config and HostConfig must match the
closed requested profile, including command/environment, initial user/capabilities,
namespaces, no network or published ports, no restart, read-only root, resource
limits, disabled healthcheck and fixed mount declarations. Unknown Config or
HostConfig fields refuse admission. The actual bind-mount set and empty `none`
network endpoint are checked separately.

Writable destinations alone are insufficient: a directory mounted at `agent.bin`
would expose a host subtree and a per-file size limit would not bound it. The
parent's precreated-file manager therefore opens and retains the actual leaf FDs
before container creation. The guard borrows these non-inheritable read-only FDs;
it cannot close or reconstruct them from JSON. Each must identify a distinct,
empty regular file owned by the parent, mode0600, nlink1, without granting ACLs.
Source names are walked without following links through protected ancestors and
must match the retained FD identities. The guard rechecks these facts around
Engine observations and immediately before start. The parent keeps the FDs until
the complete owning sandbox has been removed and absence confirmed.

When transporting output, the producer exposes two known writable leaves; the accepted exporter
exposes three; the final reverifier exposes none. A separate negative-test profile
may alias the same already-bounded Agent leaf beneath a read-only test tree and
add one 1 MiB scratch tmpfs. It cannot add another host inode or writable host
directory. Existing 192 MiB per-file OS limits and additional syscall filtering
remain required. Two/three leaves have logical bounds of 384/576 MiB; physical
filesystem quota qualification is still separate.

`ObservedCreatedLaunch` has no JSON constructor. Its factory queries the fixed
local Engine itself and checks the real retained FDs. The required `before_start`
call repeats inspection and verifies the owned snapshots before the caller's
start operation. Its summary is an observation for the parent journal, never an
execution permit or source/recipe/signing authority. Python object privacy does
not protect against hostile code in the same trusted parent process.

The qualification includes real three-sandbox individual-role flows in Community
ARM and Enterprise Intel: producer removal and capture2, verifier/export removal
and capture3, then independent read-only reimport. Configuration observations do
not establish compiler faithfulness or cryptographic source provenance. The
fixtures remain synthetic version9.99.1 and unapproved pins/recipe expectations,
not genuine reserved Agent releases. The local profile also does not establish
all role/edition/architecture combinations, the native macOS OS matrix, Apple
identity/entitlements/signatures/notarization, or installation/update/uninstall/MDM.

Pending files are qualification tracking. In the opt-in
[owned operation](factory-owned-operation.md), the real local supervisor now also
commits a separate private synchronized registry and complete launch declarations
before creating the unsigned builder. It retains actual IDs/spec/FD observations,
removes producers before captures and calls `finish(unsigned)` only after the
complete manifest reimport and same-claim checks. This closes the local journal
link, not approval of fixture inputs or production manufacture. A partial
intention or summary cannot construct a handle, permit restart or replace
uncertain stop/close/ACK reconciliation.

The optional [frozen-context qualification](qualification-frozen-context.md)
adds a separately owned preparation sandbox before the builder. Its stopped
capture becomes the read-only original context for the three existing stages;
the same launch guard applies to all four. This supplies local continuity of
unapproved fixture inputs. The separate owned-operation mode adds its journal
link; neither mode grants release authority.
