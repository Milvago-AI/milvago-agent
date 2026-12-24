# Publishing and starting native service jobs

This internal contract covers filesystem publication and supervised startup.
Complete installation and qualification on macOS remain open.

`finish-macos-installation` is the supervised post-enrollment entry for
preparation, publication and startup in one invocation. It accepts the same
bounded JSON request as preparation and keeps one Source, both original locks
and the deadline captured before input. Fresh preparation retains its original
records before closing producers. Completed preparation must admit the same
effective request. Its original proof and the publication proof remain retained
through the final Agent health check and checked closes.

A final discovery receipt that exists must reopen successfully. An invalid final
never falls back to recovery. Without that final, only the original bounded
publication recovery is allowed, with current manufacture authorization and
unchanged original files. A valid historical final can use the observation
budget for startup after manufacture expiry. It grants no authority to manufacture
preparation resources, components or discovery files. The validated startup can
still create its bounded private intent and acceptance journals. Repeated observations retain the minimum of all UTC and
monotonic TLS deadlines, including the intermediate publisher observation. A
later absent cap cannot erase one already captured. Final guards run after the
Source and other handles close, without restarting the operation clock.

The startup acknowledgement proves Agent readiness and accepted bootstrap
requests, subject to the existing same-boot rules. It does not establish that
Maintenance performed its first work: RunAtLoad can encounter the coordinator's
still-held enrollment lock. Actual periodic execution, launchd's full in-memory
configuration, native Mach/signatures, system trust and the complete installer
remain unqualified. The scoped flow campaign passed 258 Rust executions and
nine compilation graphs in both editions; Linux native-admission and service
manager stand-ins remain explicit. Clean focused reviews are not an absolute
guarantee of absence of vulnerabilities.

`publish-macos-service-jobs` is a supervised Root operation in the
Community endpoint, Enterprise endpoint and actual Enterprise Bridge. It takes
no arguments or stdin. It publishes the already prepared two-job bundle into
the existing `/Library/LaunchDaemons`, at the fixed edition Agent and TLS
maintenance names. It never creates this system directory, invokes a shell or
runs `launchctl`. Discovery files are installation effects: macOS may load them
at a later boot or administrative request. A successful file transaction does
not prove that launchd accepted or started either job.

`prepare-macos-installation` prepares the local job bundle and requires the fixed
boot discovery names, staging names and discovery receipts to remain absent.
It writes its schema 3 completion after the service child and the native
inspection return successfully. For a coordinated installation, the separate
publication operation requires both preparation records. It reopens the
original anchor, handoff, maintenance, component and optional TLS receipts and checks their
identities, contents and current signed authority. A fresh child under the
service identity verifies the prepared state and opens the maintenance inlet
for writing without modifying it. The mode is bound to its private
request. Ordinary service startup still requires the published state.

Repeating this explicit publication operation can resume a coordinated schema 2
transaction. It first reopens the original preparation and transaction records
and repeats native inspection and the service-identity preflight. The private
request binds the recovery mode. The service checks the recognized public
discovery layout. Root separately verifies the original files against its
private journals. The installed runtime continues to require the published mode.

`start-macos-services` takes no arguments or input. It reopens the preparation
and publication receipts, validates the fixed plists and repeats the
service-identity preflight. It queries the system authorization for each plist.
A fresh attempt calls `/bin/launchctl bootstrap` in the system domain for that
fixed path. Matching accepted jobs and the pending Agent path described below
do not repeat that command.
A denied or unknown authorization stops the operation. The Agent must acknowledge
readiness for the expected edition, release and enrolled state before the command
asks launchd to load Maintenance. It checks readiness again at completion.
Maintenance acceptance records a successful bootstrap command. Native execution
of Maintenance and the native health protocol still require qualification.
[Apple Service Management](https://developer.apple.com/documentation/servicemanagement/smappservice/statusforlegacyplist%28at%3A%29)

The health receiver checks in to the fixed App Group Mach service after the
activated browser IPC listener is validated. The initial header carries a
positive correlation identifier and one private send-once reply right. Only a
kernel-observed Root sender receives a private ordinary send endpoint. The Root
installer authenticates that grant's kernel audit trailer against the expected
service UID, Developer ID requirement, qualified CodeDirectory hash, hardened
runtime and closed entitlement profile with the shared Security.framework
checker in its supervised child.

The installer sends the complete 256-bit prepared Facts commitment as eight
header-only words, then a commit header with the original identifier and a new
send-once reply right. Each word and the commit must have the exact original
Root audit identity. The private endpoint distinguishes these phases by their
right envelopes; no variable payload, descriptor or out-of-line memory is
accepted. The words carry only a commitment to public measurements.

The running service requires its fixed installed state path. Under its own
credentials, it independently measures the Root-owned anchor and runtime,
account UID/GID and record GUIDs, machine, installed state and credential
generation, current verified policy/catalogue, native TLS scope and current TLS
generation. Its read-only installed preflight does not publish a state floor.
It compares the complete Facts commitment before and after the enrolled, ready,
matching edition/release health handler, then rechecks stop flags before ACK.
The installer requires the final ACK's full kernel audit identity and inspected
process digest to match the private grant, and repeats signing inspection.
An expired idle receive starts another poll after the stop checks. A probe is
capped at five seconds within the original startup deadline; the service's
measurements retain the same supplied deadline. [Apple guest code attributes](https://developer.apple.com/documentation/security/guest-attribute-dictionary-keys)

The native read-only account observer now permits Root or the requested
service's exact real/effective UID and GID. Installation operations still
require Root. This corrects the previous unconditional Root-only reader guard,
which prevented the native preflight from reading account metadata after its
permanent privilege drop. Actual OpenDirectory access to the required closed
attributes under the service identity remains unqualified.

Private intent and acceptance records bind each job to the kernel boot session,
preparation and publication. Startup resynchronizes reopened records before
relying on them. Schema 1 acceptance records a terminal successful bootstrap.
A matching same-boot pending Agent intention can instead be reconciled when
system authorization is enabled and fresh authenticated health proves the exact
prepared Facts. It retains the original intention, does not repeat Agent
bootstrap and writes an exclusive schema 2 readiness acceptance with that
intention's witness, Facts and responding process digest. This distinct receipt
does not assert that the uncertain earlier bootstrap returned success.

The recorded process digest is historical. Reopening the receipt validates its
shape and bound facts, then requires fresh health; another currently admitted
signed process may respond. It does not require one PID to survive indefinitely.
Failure of the pre-admission intent resynchronization or health proof creates
no new readiness acceptance. A later write, synchronization or close failure of
the new receipt can preserve a partial or complete private file for
reconciliation. Intent replacements, including same-byte replacements after
observers, are refused. Pending
Maintenance, a new boot and preparation or policy drift still require further
reconciliation. The filesystem measurements and signed responder do not
attribute launchd's in-memory configuration to a particular loaded instance or
prove future periodic Maintenance execution.

The current scoped campaign passed 332 Rust test executions and nine compilation
graphs over 21 fresh profiles on matching sources. Its 40 preparation/startup
cases per edition include 13 startup cases and four new pending-Agent cases.
Eight portable health cases cover readiness, framing, right phases, all digest
word bits and sender continuity. Linux service-UID fixtures independently
measure Facts through the shared implementation and assert read-only behavior.
Account-reader and Mach/component regressions also pass in both editions.
The six Mac ARM/Intel entry graphs include Safari with SDK 26.5/minimum 15;
the other graphs cover Windows and the actual Enterprise Bridge on Linux.
Apple inspection, authorization, bootstrap and authenticated health are named
stand-ins in coordination tests. Native Mach exchange, OpenDirectory, signing,
suspension/shutdown, launchd loading and the supported OS matrix remain to be
qualified. The earlier 636 Rust/70 Python campaign is historical; it is not
added to these current results.

The earlier standalone publication path requires the absence of both
coordinator records. Partial or old coordinator records require reconciliation.
The prepared publication retains the original records and deadlines through
filesystem publication. Native Review and application inspection closes before
the first discovery write. Protection after that point relies on Root custody
and serialization of installation operations.

The existing enrolled Source, current signed policy, historical signed release,
both account GUIDs, machine and original pre-observation deadline remain bound.
The real producer requires the complete private service-layout journals, their
matching public receipt and actual fixed resource nodes, plus the exact prepared
job publication. It reuses the existing Root layout scanner: delegated private
nodes are checked by named metadata without reclaiming them. The service's own
startup reader checks their ACLs under its real identity. Root CHOWN-only tests
do not gain DAC_OVERRIDE or FOWNER.

Agent and Verifier expectations come from the retained signed release. Their
protected descriptors, full-byte hashes and native signing observations are
checked before effects, before committing the witness and before acknowledgement.
Every observer callback is followed by artifact metadata checks before the
publisher continues. Linux test fixtures explicitly substitute only the native
inspector and use dummy bytes that are never executed as Agents.

The discovery directory and both final files must be Root0:GID0, respectively
0755 and0644, with no granting ACL. Files are regular, single-link, at most16KiB.
The paths, labels, executables and job dictionaries are fixed by the signed
installation inputs. Fresh publication requires the fixed final names, hidden
stages and private transaction records to be absent. Recovery accepts only the
original recorded files in a recognized transaction state. A different inode
requires reconciliation even when its bytes appear identical. Other
applications' entries are preserved.

A durable exclusive `installation/service-launchd.intent.json` precedes effects.
It binds an invocation UUID, complete source commitment, exact prepared job
publication and retained discovery-directory identity. Coordinated schema 2
also binds the original preparation completion witness. The public receipt keeps
schema 1. Both job files are first written and synchronized under fixed hidden
`.pending` names. Their writer descriptors close while protected readers remain
retained. The pair then advances through separate exclusive renames. A crash
between the renames can leave a partially promoted pair.

Before the first promotion, the durable private
`service-launchd.prepared.json` binds the intention witness and each original
job's device, inode and modification time. Before receipt promotion,
`service-launchd.receipt-ready.json` binds that pair journal and the original
public receipt file. Recovery rechecks the exact bytes, identities, Root
ownership, modes and single-link properties. It resynchronizes the retained
files and journals under the original operation deadline before continuing.
Existing final files retain their inodes. Exclusive rename rejects an occupied
destination on a filesystem supporting this operation. [Apple rename manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/rename.2)

Only after both actual files and their identities have been checked does an
exclusive rename publish `service-launchd.json` under the edition's public Root
directory. This canonical witness binds the private-intent digest, exact prepared
publication and discovery/file device+inode identities. The producer rechecks
the actual consumer after the last observers and checked descriptor closes.
The native service startup and Root maintenance entry both require this complete
witness and exact matching job files, with the staging names absent. The Root
startup command also retains both schema 2 journals and the original job and
receipt files. It checks them through authorization and resynchronizes them
before bootstrap. Completed historical schema 1 publications remain readable
when the new journals are absent throughout observation. Missing, partial,
replaced, altered or noncanonical data requires reconciliation. Attribution to
launchd's in-memory state and native confirmation of the signing checks remain
separate qualification requirements.

Interruption may leave a hidden stage, one final job, both final jobs without a
witness, or a complete publication whose acknowledgement was lost. The explicit
publication command can resume the original intent-only state, a recorded pair
at either promotion, a recorded receipt stage or a completed transaction.
The unchanged preparation, current signed authority and original recorded
identities must still match. Existing startup attempt or acceptance journals
require the separate startup reconciliation path.

An interruption during file creation, before its corresponding journal becomes
durable, can leave an orphan. Orphans, incomplete historical transactions,
contradictory names and replacements are preserved for reconciliation. A
complete public witness can survive an acknowledgement error. Incomplete
discovery can register launchd sockets or Mach names before the process refuses
startup. The discovery and live launchd states require independent observation.

The earlier filesystem recovery campaign passed 324 Rust test executions and nine
compilation graphs over 21 fresh profiles. It covers 36 coordinated preparation
and startup cases per edition, the retained preflight, standalone publication,
job and component regressions, six macOS ARM/Intel graphs with SDK 26.5, two
Windows graphs and the actual Enterprise Bridge Linux graph. The Linux
scenarios substitute Apple inspection, authorization, bootstrap and health.
Tests assert the precise expected files at eight interruption boundaries before
checking that recovery preserves their inodes and bytes. They also cover
missing journals, same-byte replacements, contradictory names, a failed
synchronization barrier, legacy completion and late journal changes. Native
execution and crash durability remain to be qualified.

This implementation assumes trusted Root and serialized installation. Writable
paths can change after observation; Apple signing APIs reopen paths. Local
offline trust is not fresh revocation or notarization. Deadlines do not prove
cancellation of every kernel/native call. Native launchd, APFS/ACL/power-loss,
account creation, all other signed bundles, loading/activation, user login,
update/uninstall/MDM, genuine release/signing and the OS/hardware matrix remain
required. Scoped tests and clean reviews cannot guarantee every vulnerability
is absent. No host or VM services, jobs, accounts, executables or trust were
changed by this development campaign.

Apple describes the discovery locations and startup socket registration in
[Creating Launch Daemons and Agents](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html).
Its [helper migration guidance](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos)
also distinguishes registration and authorization. This implementation does not
claim SMAppService registration or macOS approval from copying a plist.

Historical validation before service-binary placement:374 Rust cases (187 per edition:17 discovery
publication cases,22 prepared-job/artifact regressions,14 resource-layout cases,
15 TLS-profile regressions,one actual-service parent and118 ordinary cases),70
separate Python plan cases and13 actual-entry compile graphs over27 fresh
profiles. The service parent exercises14 scenarios per edition (three resource,
five prepared-job and six discovery-file cases) with real numeric service
credentials, empty supplementary groups and no effective/permitted/inheritable/
ambient capabilities inside the offline Linux sandbox. These credentials do not
qualify launchd's native supplementary-group setup.

The first attempt observed4 passes and9 failures because the Root publisher used
the private-node service reader under CHOWN alone. It now reuses the existing
Root scanner without increasing capabilities. A separate13-pass/1-fail run
reproduced the omitted original installed-operation deadline before its fix.
Both preliminary runs are excluded from374; all29 owned IDs are absent. The
library-only400 and additional CLI120 results of the previous lot were not
replayed or added here. Cross-checks use SDK26.5/min15 for Mac ARM/Intel, plus
Windows/Linux. No positive native signature, job loading, account creation or
genuine installable Agent/package is established by this campaign.
