# Coordinator freeze before migration

Internal implementation and qualification contract. This is not a supported
production installer procedure until signed native qualification has passed.

The immutable generation store and permanent quota-origin abstraction are
implemented. Runtime publication readers, quota consumption and the startup
record directory now share the verified selection. Its legacy base and frozen
ancestors are checked, and the operation keeps its selected Head across callbacks.
Historical generations are rechecked against original inode, metadata and content
fingerprints one at a time, keeping descriptor use bounded. Incomplete generation
names never fall back to legacy startup; a current-generation freeze blocks use.

These paths, the selected-generation freeze writer and same-release migration
command have isolated tests and Mac compile checks. They retain the stopped
scope, current quota and exact successor through publication and release
state/entry locks before startup. No working
native migration, signed package or native agent is claimed by these checks.

`freeze-macos-network-coordinator` is a no-argument, no-stdin administrative Root
operation, executed by the existing owned command supervisor. It is separate
from the terminal retirement seal. It withdraws only the network coordinator;
it does not deactivate the Provider or remove trust, data, accounts or services.

The operation admits the verified selected generation, or the exact legacy
publication and its closed historical schema1/schema2 recipe with two Mach
services. Legacy startup retains the current schema2/three-service requirement.
Historical admission retains original intent,
prepared record, receipt, inode and any quota marker. Current quota, pending
request, stage, floors and history are never initialized, reset or removed.

Before effects, it retains enrollment/state locks and both coordinator locks,
then durably publishes a private freeze intention. New-code App mutations and
host quota acquisition refuse a present freeze, including corrupt records.
Describe/authentication/readiness observations remain available. A separate
entry lock guards the real daemon's initial identity exchange and Mach check-in;
it is distinct from the installer startup lock, which spans bootstrap/readiness.

The exact original plist is moved exclusively and on the same filesystem from
LaunchDaemons into the selected generation's `retired-network-coordinator.plist`,
or `installation/retired-network-coordinator.plist` for a legacy publication. The inode,
bytes and mode0644 are retained. There is no copy/unlink fallback, replacement,
symlink adoption or cross-device fallback. Final original-file/fence checks run
after observers and immediately before the rename under the original deadline.

The selected generation owns its freeze, stop, acceptance and observation
records. Its v2 freeze commitment binds the original selection Head, publication
and plist witness. A fresh retry cannot adopt a same-byte replacement Head.
Moving that original Head into history later preserves its relative name and
inode. Earlier experimental generation commitments that omitted this binding
are not treated as proof for a newly captured Head. Root legacy history and the
permanent quota origin remain unchanged.

A loaded job causes a separate durable one-shot stop intention before fixed
`launchctl bootout system/ai.milvago.<edition>.network-lifecycle`. Command success
means acceptance only. A retry never repeats an already intended stop: it must
observe the job absent. An uncertain still-loaded job remains pending.

The public system-domain SMCopyAllJobDictionaries result must be a complete
nonnull bounded array with unique typed labels; NULL means error. The process
survey excludes exactly the current signed Root worker and supervisor. Other
Root processes in the edition's signed namespace forbid completion. The managed
nonroot service and user applications may continue running. Independent job
absence brackets fresh process surveys, including on completed retries.

The private observation record is point-in-time evidence. It is not a future
launch guarantee, global quiescence proof, deletion permit or migration grant.
Next-generation migration must retain the historical witnesses, prove fresh
stop state and preserve quota continuity across release/context changes.

Native limits: ServiceManagement's dictionary API is deprecated; its availability
and semantics require qualification on every supported OS. Cross-compilation and
Linux fixtures do not establish native Mach, Security, APFS/power-loss, process
visibility, actual launchd behavior or continuous absence. Apple signing and the
full macOS15/26 ARM+Intel and27ARM runtime matrix remain outstanding.

Primary API contract:
https://developer.apple.com/documentation/servicemanagement/smcopyalljobdictionaries(_:)

Cross-release constraint: the process survey authenticates this command's worker
and supervisor against the currently installed Agent pins. Running a different
updater binary does not supply that authority. A real update needs the authorized
old helper or an explicit signed updater handoff before runtime replacement. The
historical reader alone does not qualify a real old-to-new release migration.
The separate [prospective release admission](release-transition.md) now records
a newer manifest under the installed update key. It is only the first phase:
actual staged artifacts, multi-release selection and executable handoff remain
required before an update can activate.

## Frozen quota reconciliation

`reconcile-macos-frozen-quota` is a separate no-argument, no-stdin Root operation.
It requires an existing valid freeze and observation; it does not create a freeze,
restart the job or repeat a stop. The job and Root processes are freshly observed
before the quota is touched and after reconciliation.

Only the already encrypted REQUEST can be replayed. Its original signature,
request timestamp, previous state and exact next state govern reconciliation.
The API accepts no new envelope and has no scanner callback. It can finish an
interrupted reservation, confirm an already applied one, or discard an originally
invalid authorization without burning quota. A clear ledger remains unchanged.
A schema1 installation without a quota remains uninitialized. Required missing,
corrupt, foreign or ambiguous records are preserved and refused, never reset.

The resulting Current file descriptor remains held through the final process
observations, until its own checked close. The original native operation budget
continues through every remaining installation close. A new inode with identical bytes is
not adopted. A successful reconciliation is not a migration or cleanup grant;
next-generation publication and cross-release authorization remain separate.


## Owned successor publication

The generation publisher can create a replacement under the same installation
and release after a completed freeze. Its caller retains the original Identity,
operation budget, startup/entry locks and live absence observations. It refuses
an existing REQUEST, staged Head or global job: this path is fresh-only.

The frozen Journal owns the predecessor Head throughout its exclusive archive
move. A transition view borrows the actual Candidate and its staged Head; it
cannot substitute a freshly captured predecessor. The new global plist is
prepared, promoted and checked against its original inode. The new selected
Head and complete ancestry are checked before an owned Published is returned.
Pure deadline guards follow filesystem checks immediately before mutations.

The quota origin is preserved. A legacy schema1 installation may initialize its
explicit dedicated origin once; schema2 and later generations reuse their
existing origin. The recovered Current remains held in PreparedGeneration
through publication and must survive the caller's final observers and lock
handoff. Old startup receipts are not authority for the new generation.

The selected and journaled cold recovery paths are described below. A different
executable/release handoff remains incomplete. The Root migration entry and
startup integration below use this publisher.
Linux fixtures and cross-compilation do not qualify native macOS operation.


The startup handoff retains the producer's original pure deadline closure by
ownership from PreparedGeneration into Replacement. Finishing the handoff does
not accept a replacement clock. Current, retired history and an independent root
descriptor remain held across bootstrap, readiness, and final close checks.

Metadata transactions acquire the existing startup lock for the duration of
quota consumption. They cannot create a missing lock or change Current while
replacement startup still owns it. Readiness does not acquire this lock, so it
can complete while metadata requests are temporarily refused.


## Same-release Root migration entry

The fixed no-argument, no-stdin `migrate-macos-network-coordinator` operation
runs under the owned Root supervisor. It keeps the original Source, installation
locks and deadline through retirement, quota recovery and successor publication.
The existing startup lock and original proofs are transferred to Replacement;
entry and Source locks close before bootstrap and authenticated readiness.

The entry starts a fresh migration for a legacy installation with no generation
namespace. It can also resume an already selected schema2 successor, retaining
its selector receipt and exact frozen predecessor. This path opens the existing
startup and entry locks, rechecks the installed Source and quota, then transfers
the same publication and recovered Current to Replacement. It creates no new
Plan, UUID, freeze or plist and does not require the successor to be stopped.

A same-boot retry with an existing startup intention only requests fresh
readiness; it does not repeat an uncertain bootstrap. Reopening a retired
predecessor is a read-only, plan-bound operation: no new fence, stop or
observation is recorded.

A pending request with complete journaled evidence can resume its original
Plan. Admission retains the request, preparation, publication, global plist and
selector receipt before quota effects. The prepared quota witness must match
the actual retained marker before a pending quota transaction is recovered.
The original plist is promoted only from its tracked stage; original Published
and Head handles remain owned through selection. No new UUID, encryption or
freeze is requested by this retry.

Missing or ambiguous evidence remains preserved and refused: both global
names, a global file without its preparation record, a missing prepared file,
an unjournaled selector, or a changed original record. A fresh writer creates
Prepared, Published and Head exclusively and cannot adopt a record introduced
by a callback. Locks and fresh predecessor absence observations span recovery;
Source and entry locks close before the existing Replacement startup.

Unjournaled-gap administration remains separate work. This path does not
authorize a different Agent executable, replace a release or qualify native
macOS operation.

## Startup after a different boot

The original startup intention and any acceptance/readiness records stay in
place. A different kernel boot-session UUID selects a private
`boot-<canonical UUID>` directory beneath that same startup directory. Its
exclusive epoch header binds the original intention, publication and parent
and child directory identities. A retry reopens that header; a directory
without its header, a substituted directory or a changed original intention
is preserved and refused.

This path requires the installed helper's authorization to be Enabled before
creating an epoch. It never submits another bootstrap or creates an acceptance
receipt, including when the original bootstrap outcome was uncertain. It
requests a fresh authenticated readiness response for the current boot and
records that response in the epoch. A disabled, unknown or unregistered helper
does not trigger a registration retry. The existing native manager reads the
kernel boot session and the legacy-plist authorization status.

This follows Apple's separation between [launchd loading jobs at boot and
starting them on demand](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)
and [the user's helper authorization](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos).
Neither a registered Mach service nor an authorization value substitutes for
the authenticated response. These API contracts do not establish successful
native execution of this implementation.

Fresh startup retains the absence of epoch history and permits a new intention
only inside its owned creation phase. Same-boot retry retains the original
intention. Epoch startup retains the original base records, header and directory.
All paths keep their captured record descriptors through final checks and
closes, under the original startup lock and operation deadline. Callback-induced
substitution or newly appeared history cannot become a fresh bootstrap.

History is bounded to 256 epoch directory names and a 4096-entry enumeration.
No automatic deletion makes room for a new boot; an exhausted or malformed
history is preserved and refused. Safe administration of these limits and of
unjournaled creation gaps remains unfinished. Linux fixtures and Mac compile
checks do not qualify actual reboot, launchd, APFS durability, signing or
inter-account behavior.

## Persistent selector identity

New generation publications use schema2 and require a private
`generation.selection.json` receipt. It binds the publication witness and the
original selector's filesystem identity, modification timestamp and bytes. The
same selector survives the exclusive stage-to-current rename and later archive
move. Runtime readers retain the receipt and include it in historical snapshots.
A cold read rejects a replaced selector even when its bytes are identical.

A stage without this receipt is ambiguous and is preserved and refused. A
receipt without its stage is also refused by the pending selector path. This
deliberately leaves a crash gap between exclusive stage creation and receipt
creation; the system does not invent an original file identity to repair it.
Older schema1 publications remain readable only without a receipt and do not
acquire this cold selector identity guarantee. This format change is a
prerequisite for the selected-successor retry in the Root migration entry.
It is also retained by the journaled incomplete-publication recovery path.

## Explicit repair of an unreceipted selector

The separate no-argument Root operation `repair-macos-network-selection` can
authorize an exact pending selector under the same installed identity and
release. This is a new administrative decision, not a claim that the missing
publisher receipt was recovered. Ordinary migration retains its refusal of an
unreceipted selector. Repair does not replace the Head, choose another Plan,
create a new generation, reset quota or stop an already selected successor.

The repair path retains the original Source, pending publication, staged Head,
any exact predecessor Head, locks and deadlines. Complete preparation and
publication evidence, the actual quota marker and fresh stopped-predecessor
observations are required before writing. It durably records a distinct
`generation.selection-repair.json` intention, then creates a schema2 selector
receipt that binds that original journal's filesystem identity and the
unchanged Head. The journal links the captured Head to the already authenticated
publication and its original intent, including the installation/release context.

The normal current and historical readers retain both receipt and repair
journal. A normal receipt refuses an unexpected repair journal; a repaired
receipt requires its matching journal. An interrupted repair reuses its exact
intention and operation UUID. Missing, partial, substituted or foreign proofs
remain refused. This implementation still requires isolated tests and native
macOS qualification before it is a supported administrative procedure.


Before continuing a journaled publication, recovery synchronizes its retained
request, intent, preparation, publication and global-file records, then rechecks
their original identities. A not-yet-initialized v1 quota is created only after
the request and intent are durable. An existing quota is checked against the
prepared marker before synchronization and recovery. Selector promotion flushes
the original Head and its receipt before the exclusive rename. A selected retry
also re-synchronizes its retained publication evidence before quota or startup.
These source barriers still require native filesystem/power-loss qualification.

The common quota recovery path also synchronizes the retained origin/marker,
Current and validated request before changing or removing a pending operation.
This covers legacy recovery as well as generation recovery. The frozen Journal
synchronizes its retained archive and historical selector before continuation;
an already archived Head does not bypass this barrier.
