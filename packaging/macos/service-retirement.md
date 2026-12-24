# System job retirement

The current-boot administrative Provider-retirement operation can now mark a
previous-boot pending lifecycle request `interrupted`. It first durably publishes
the current administrative request and completes any exact staged retirement
fence. It retains the original request, all UID/GUID owners and unknown history;
interruption supplies no OS observation or cleanup authority. Only a fresh
authenticated App retirement request may proceed. Old tickets cannot validate,
settle or report observation. Same-boot pending work is never abandoned by age.

The boot value comes from the existing kernel reader, with original installation
and administrative publication checks before and after the operation. Apple's
[XNU boot initialization](https://github.com/apple-oss-distributions/xnu/blob/main/iokit/Kernel/IOPMrootDomain.cpp)
generates the boot-session UUID; its
[sysctl definition](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_sysctl.c)
is read-only. The recovery inference concerns the old process only: saved network
configurations may survive a reboot. The fresh administrative invocation also
reconciles an exact historical administrative intention: it first completes the
original staged publication, which is unusable by the current-boot App, then
replaces it with a fresh current-boot request. A current-boot view beside another
staged intention, or a same-boot pair of administrative intentions, is ambiguous
and refuses. Original descriptors and captured absences are retained throughout;
the historical boot selects bytes only and never becomes a Host guard.

For a retiring lifecycle journal, an exact staged interruption from an earlier
boot can be completed if the pending caller also belongs to an earlier boot.
Owners, unknown history, request identity and revision remain exactly those of
that legal transition. Generic settlement, observation, another owner's state,
or interruption of a current-boot caller cannot be adopted. Foreign or ambiguous
staging still refuses without deletion or reset. Root remains available for
withdrawal; complete multi-user configuration reconciliation,
same-boot crashed-owner recovery and native qualification remain unfinished.

`retire-macos-service-jobs` is the thirtieth supervised Root operation in both
editions and the actual Enterprise Bridge. It accepts no arguments or stdin.
It records acceptance of retirement of the two published system jobs during one
boot. Native qualification and the complete update/uninstall workflow remain
required before distributing an installation recipe.

The command captures its original thirty-second budget before native account or
machine observations. The worker retains its forty-second supervisor, thirty
CPU seconds, sixty-four MiB file ceiling and forty-five-second owned-group
fallback. Both launchctl children remain in that group. Leases constrain the
operation but cannot interrupt an already blocked kernel call.

Admission uses the original Root Identity: authenticated encrypted enrollment
Store, runtime/release binding, account GUIDs, machine and publication journals.
Current policy, catalogue, TLS certificates and manufacture deadlines may have
expired. The preparation archive retains its original records and anchor and
links their canonical witnesses to the original publication. This archive only
admits retirement; it cannot provide a publication budget or VerifiedInputs.

The Root-private `service-retirement.intent.json` binds a random operation ID,
boot UUID, edition, static installation/release commitment and both publication
witnesses. Its exact public copy, `service-retirement.json`, blocks new Root
Source use, bootstrap continuation, service-source loading and cached publication
guards. The containing application's retained native expectation reader checks
the marker before and after its reads. Any marker entry, including a symlink,
directory or malformed content, refuses activation authority. Marker removal or
reset requires a later explicit lifecycle/reconciliation decision.

Six journal files are Root/wheel `0600`; the public marker is Root/wheel `0644`.
Their writer admits only these seven exact names with the corresponding private
or public parent and at most4096 bytes. Normalization to GID0 uses the original
lease, including when a different filesystem GID would otherwise be inherited.

The order is fixed: TLS maintenance, then Agent. Each call invokes the verified
`/bin/launchctl` with exactly `bootout` and one closed service target:
`system/ai.milvago.<edition>.tls-maintenance` or
`system/ai.milvago.<edition>.agent`. Paths, labels, domains and PIDs cannot be
supplied by input. The environment and inherited descriptors use the existing
closed spawn path. The executable's original identity is rechecked, the exact
owned child is stopped/reaped on failure and group cleanup remains armed.

A durable private intention precedes each call. A separate acknowledgement is
created only after a terminal successful result and revalidation of original
records, publication, native account/machine observations, boot and time budget.
Every original FD stays held through the later job and final receipt. After
those records close, only the captured time budget is checked; no further Host
observer can turn a changed filesystem into a successful acknowledgement.

Retry can continue from a durable maintenance acknowledgement into a fresh
Agent request. Both confirmed acknowledgements can reconstruct a missing final
receipt without issuing native requests. An intention without its acknowledgement
is ambiguous and refuses replay. Corrupt or partial journals, changed boot,
installation/account/publication drift, substituted original files and stale
operation budgets require reconciliation. No reset or generic native error is
converted into successful absence.

The receipt describes `bootout` acceptance. Process quiescence, children of the
service, Provider deactivation, user agents, trust removal and file/account
deletion need their own subsequent verified steps. The published plists remain
discoverable at the next boot; the marker prevents the Agent from regaining its
installed source authority. Old boot receipts cannot attest a newly loaded job.

Apple documents explicit service-target retirement in its
[service administration tutorial](https://it-training.apple.com/compliance/tutorials/course/sec050/).
The SDK26.5 `launchctl(1)` manual states that `print` output is not an API; this
implementation never parses it. `SMAppService.statusForLegacyURL` describes user
authorization and cannot establish loaded-job absence. Apple separately defines
system-extension removal through the containing application in
[the SystemExtensions lifecycle](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers).

Portable qualification exercises real files, Root ownership, actual preparation
and publication, service UID exchanges, locks and journal durability. Apple
authorization/launchctl observations remain stand-ins. The exact small native C
marker predicate is extracted into an isolated portable fixture; this checks its
lookup/error behavior, not Darwin signatures, APFS, framework callbacks or actual
system-extension removal. Native OS15/26 ARM+Intel and27ARM, genuine signed
artifacts, installer/manual/MDM delivery and full lifecycle qualification remain
open. Scoped tests and reviews do not guarantee the absence of every defect.

## Containing-app Provider withdrawal

The containing app now has a separate removal action. It admits a retained,
canonical Root service-retirement request for the current boot and the installed
release. That context cannot activate or replace a Provider. Revocation of an
active authorization breaks that context locally; artifact/signature and close
failures retain the separate irreversible process-wide refusal.

Both controllers share one main-queue lifecycle arbiter. Its local generation
only correlates callbacks; a separate Root UUID and boot identify the durable
operation. Pending approval, preferences work and connection startup retain it.
Uncertain submission, reconciliation and reboot quarantine it. A completed
connection requests Root settlement before releasing the local lease; its
remaining observer only reads connection state. Settlement does not prove
global absence or authorize deletion.

Removal first queries the exact owned extension. It loads at most one recognized
configuration of this signed app, stops that exact connection and observes it
stopped before removal. Successful preference removal is followed by a fresh
loadAll result with no managers. Only then can it request deactivation of the
fixed extension identifier. A completed request requires a fresh properties
query showing no extension. The app then loads preferences again, including
when the provider or manager was already absent. This final read must return
an empty list without error. A new configuration is left untouched and the
operation requires reconciliation. The app shows removal only after Root
acknowledges the observation. A missing acknowledgement cannot confirm it.
A reboot result has a separate state and never means removal is already effective.
These observations are sequential and do not lock preferences against later changes.

These UI observations do not authorize Root deletion, prove all processes or
flows quiescent, or implement removal of trust, files or service accounts.
Cross-user/process pending operations, app-sandbox access to retained public
Root inputs, approval/cancellation, preferences notifications, reboot recovery
and actual signed OS behavior require native qualification. The existing
boot-bound Root journals cannot be replayed after reboot; a subsequent Root
lifecycle reconciliation step remains required. No genuine Agent/package,
Apple signing authority, or complete uninstall qualification is acquired here.

## Fresh service-UID process observations

Every retirement invocation now repeats a bounded process check before and after
its final acceptance record, including retries that already have both durable
job acknowledgements. A failed check keeps those acknowledgements and any final
record; a later invocation rechecks processes without replaying either bootout.
The record still describes job retirement acceptance and never caches absence.

The native check uses public SDK libproc filters for effective and real UID.
Each query supplies exactly one pid_t initialized to -1. For each family, a Root
UID0 positive control must return exactly sizeof(pid_t), errno0 and a nonnegative
PID (including kernel PID0). The dedicated service UID query must return zero,
errno0 and the unchanged sentinel. The EUID/RUID pair is repeated. The API errno
is reset before and captured immediately after each call, before any guard.
All sixteen maximum calls across the two checks retain the original operation
budget, Identity, journal/publication descriptors and private locks. Original
account, machine and boot are revalidated around both checks. There is no signal,
process-name parsing, arbitrary PID input or dependency on a full PID list.

The one-PID filtered query avoids the ALL-list truncation ambiguity: saturation
can only stop that filtered loop after finding a match. This follows the current
[Apple kernel implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/proc_info.c)
and [libproc wrapper](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/libproc/libproc.c);
it still needs qualification on the supported native OS matrix.

These non-atomic passages establish only that no effective/real service UID match
was observed during those calls. They do not cover transient credential changes,
saved UID, GID or supplementary groups, Root maintenance, the Provider, containing
apps or other identities. They confer no permission to remove trust, data or
accounts and are not a substitute for the required authenticated global lifecycle
reconciliation and quiescence before cleanup. Errors and partial results never
become absence. No absolute absence-of-vulnerabilities guarantee is implied.

## Withdrawal of discovery files for subsequent boots

`unpublish-macos-service-jobs` is a supervised Root operation with no arguments
or standard-input payload. It keeps the original 30-second budget, installation
identity, enrollment/state locks and all publication/retirement proof descriptors.
It requires the complete, canonical retirement archive, including both accepted
job attempts; missing or malformed records are never repaired or replayed here.

Only the two exact installed LaunchDaemons plists can move. Maintenance moves
first, then Agent, by exclusive same-filesystem directory-relative rename into
`installation/retired-tls-maintenance.plist` and
`installation/retired-service-agent.plist`. The existing destination directory
must be Root-owned mode0700. The original files remain Root/wheel0644 with their
original inode, bytes and mtime. Their original open-file descriptions remain
held across rename. The post-rename name and ctime are checked separately from
immutable publication provenance. Neither destination is in the generic writer
namespace. There is no copy, unlink, chmod, directory creation or EXDEV fallback.

The two new private Root/wheel0600 journals, bounded to4096bytes, are
`service-unpublish.intent.json` and `service-unpublish.complete.json`. The intent
is durable before either move. The historical publication and retirement proofs
are resynced under their original descriptors before creating this intent. An
unexpected completion appearing during a pending invocation refuses further moves.
Each moved file and both parents must sync before
completion. Recognized states are both original files, only Maintenance moved,
and both moved. Collisions, duplicate/missing locators, reverse order, pending
publication stages, changed proof descriptors or payloads require reconciliation.
A retry preserves the original journals and moved inodes; both moved without a
completion may produce only that missing completion after full revalidation.

The retirement boot identifies historical authorization. A fresh boot observation
is held and rechecked throughout each withdrawal invocation; a later invocation
may resume after reboot without rewriting history. This only withdraws future
job discovery. It does not observe currently loaded jobs, replay bootout, run
process probes, stop a Provider, confer cleanup authority or update the public
retirement marker for containing-app admission after reboot. That separate Root
reconciliation, global quiescence, cleanup and native OS qualification remain open.

TLS policy refresh also checks retirement under the retained Identity locks,
not only in the native entry before acquiring them. First publication, higher
signed revisions and exact replay all refuse after retirement. The publication
guard repeats this check around account/machine observations. This closes the
precheck/lock interleaving without denying the historical Identity needed for
retirement proof reading or discovery withdrawal. Native/global qualification
and complete lifecycle cleanup remain separate requirements.

Service runtime admission requires the retirement marker to be absent before and
after decoding its protected requirements and again after native layout/job gates,
before the directory closes and the pins can enter the service cache. This denies
a new service while discovery plists still exist during retirement. Historical
read_document/read_client remain available to the Root retirement and containing-app
consumers: public requirements alone never authorize startup or a flow. A cached
snapshot is not a continuous stop monitor, and a marker can appear after a completed
admission. These guards do not establish global quiescence or cleanup authority.

## Provider removal request after reboot

`authorize-macos-provider-retirement` is a separate supervised Root operation,
with no arguments or stdin. It verifies and resyncs the completed historical
retirement archive and publication provenance, retaining the original Identity,
locks, descriptors and 30-second budget captured before NSS. It publishes a new
canonical eight-field REQUEST for the current boot at provider-retirement.json,
using only .provider-retirement.pending as staging. Both leaves are public
Root/wheel0644, bounded to4096bytes. This is an administrative removal request,
not a current job acknowledgement, process observation or cleanup permission.

The original service-retirement.json and all six private retirement journals
remain unchanged. A valid same-boot final request is a readonly retry. A canonical
old-boot final with the exact same source/release/publication may be atomically
replaced. An exact current-boot pending request can resume; a foreign, partial,
malformed or old-boot pending requires reconciliation and is never reset or
adopted. A completed publication may remain visible when a late check refuses
the command acknowledgement; its authority remains removal-only.

The containing app chooses the Provider request when present, otherwise the
legacy service request. It retains that selection with its descriptor and checks
both on every use. A priority change, pending ambiguity, disappearance, replacement
or stale/malformed preferred request refuses without fallback. All Active
consumers also deny final and pending Provider markers, including orphans. These
changes do not establish loaded-job or global process absence. AppSandbox access,
real signed OS behavior and the complete OS matrix still require qualification.

## Stop observation in an already running service

The actual FlowService owns a retirement monitor after the installed owner and
child-process descriptor sealing have succeeded. It retains the captured public
directory; its expected digest comes from the pins already admitted by this process.
The monitor never adopts a new reference from a later runtime document. It
reopens only the fixed public installation path, compares original/fresh
directory identities and runtime pins, and denies all three retirement entries.
Real and effective service UID are checked before and after the native reads.

A failed observation, changed pins/directory, retirement entry or monitor panic
sets the process's irreversible stop request and closes the bound service stop
flag, owner replies and flow admissions. A later valid file cannot reopen the
same process. Startup keeps the monitor through partial failures. Shutdown closes
authority before joining its exact thread; the retained original directory is
explicitly closed when the source is released.

The interval is 250ms, not a hard stop deadline: scheduling, blocked filesystem
calls, already entered IO and joins may take longer. This is local cooperative
stop propagation, not proof that every process or connection is gone. It adds no
Root cleanup permission or native OS qualification. Cross-process/user pending
activation, Provider/maintenance coordination and the complete lifecycle remain
separate requirements.

## Durable network-operation fence

After the current Provider retirement request is durably published, the Root
command also fences `installation/network-lifecycle.json`. This closed canonical
journal is Root/wheel0600, bounded to4096bytes and bound to the original runtime,
release and installation context. It uses the already-held enrollment lock only
during this bounded command, never during a user approval dialog.

Retirement retains any earlier pending operation, including its original boot,
full audit token and authenticated-process digest. A later boot, disconnect or
elapsed time cannot clear that operation. The state model allows one pending
operation globally, exact caller/ticket/boot settlement and no activation after
the retirement fence. A settled operation is not evidence of global absence.

A fixed private stage is synced before atomic replacement and both file and
parent are synced before acknowledgement. An exact interrupted fence transition
can resume as metadata only, even across boot; foreign, malformed, noncanonical
or inconsistent state is preserved and refused. An old-boot grant is never
resubmitted or settled by this retry. Current-boot public request publication and
this private fence retain separate meanings; failure after public publication
requires reconciliation and never claims rollback.

## Root lifecycle backend and ingress

The direct `coordinate-macos-network` entry owns the launchd Mach receive right;
its supervised child does not check in on the parent's behalf. The service name
is `TEAM.ai.milvago.EDITION.network-lifecycle`. There is no registration or lookup
fallback. Job publication and installation integration are still missing.

Each request runs in a bounded Root child. A private unnamed socket supplies the
request and the kernel-observed application audit token; that child verifies the
socket creator is its actual Root parent with the exact selected Agent signature.
Public frames contain only a closed action and, for validation/settlement, a
ticket. Caller-supplied PID, UID or audit fields are not accepted. The historical
v2 binding projects the selected Agent and App separately; the two Provider pins
are not an architecture-indexed selection. No enrollment or state lock survives
the returned reply or a human approval dialog.

Activation and retirement grants are now persisted before their response. Status
is observational and cannot become a grant. Validation derives the operation
from the retained pending request and denies activation after the private fence.
Retirement also requires an existing current-boot administrative Provider request;
an application cannot create that authority. Settlement requires the exact caller,
ticket and boot and remains a statement about that request, never global absence.
An interrupted publication, disconnect, expired deadline or reboot never clears
pending work. Fresh grants cannot adopt an ambiguous private stage.

The journal original remains held across the final caller/host callback and is
checked again afterward, before closure and response. Validation retains the
same original that selected its operation instead of adopting a later capture.
Equal bytes in a replacement inode do not preserve that witness.

Active grants/validation retain a captured signed policy/catalogue budget through
all closes. A private expiry/remaining-TTL claim is converted by the owned worker
and supervisor into local continuous/UTC/monotonic caps anchored before their
work begins. The final Mach send intersects its local timeout with those caps;
it cannot renew them. Active public replies carry UTC expiry milliseconds in
words13–14 and remaining TTL milliseconds in word15; the App client must retain
an equally conservative cap from its original request. Other replies keep these
words zero. Already queued messages cannot be recalled. Historical status,
retirement and settlement do not gain a manufacture or Active-policy freshness
requirement.

## Containing-app Root client

The actual controllers now use a serial asynchronous Mach client. They acquire
the Root operation after retaining their installed identity, explicitly validate
the same UUID before each system request, preferences save/removal, tunnel start
or stop, and recheck identity and the live permission immediately before the
effect. The synchronous replacement callback can only use an already validated
live permission; it cancels otherwise. No Root RPC runs on the main queue.

The first private header is authenticated before any command words are sent.
The kernel audit token selects a Root process through the public
[Security guest API](https://developer.apple.com/documentation/security/seccodecopyguestwithattributes(_:_:_:_:)).
The client checks Developer ID, exact Agent identifier, selected CDHash and
hardening, then requires the same complete audit token on the final response and
repeats authentication. The expected selected pin comes from this running App's
sealed 128-byte section, never from a candidate artifact being inspected. The
service name is an immediate child of the existing application group, following
Apple's [Mach IPC naming rule](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.application-groups);
no broader lookup exception is added.

Each exchange captures continuous, monotonic and UTC clocks before HELLO. Its
five-second IO deadline and the returned Active expiry/TTL cannot be re-anchored
at reception or after a human delay. Once a receipt fails its permission check,
it stays unusable. A new explicit authenticated Validate of the same UUID may
produce a separately capped permission from current Active state, preserving
the original Pending journal. It never replays Activate or Retire. Retirement
permissions retain the local five-second cap even though their wire TTL is zero.

Private grants use a 24-byte header plus a 52-byte audit trailer; final replies
require the full 88-byte message plus that trailer. Exact framing, fresh positive
correlation IDs and owned send-once rights are required. Unexpected received
rights are destroyed. Ambiguous moved-right ownership permanently closes this
process client without deallocating uncertain names or retrying a possible
commit. A timeout can leave durable Pending work and requires reconciliation.
Security/bootstrap calls can return late; one process-wide outstanding exchange
and a main-queue timeout prevent late results from authorizing effects.

Global native observations and Root cleanup remain to finish. Portable C/Root fixtures and actual Objective-C cross-linking
do not qualify native Mach rights, Security, AppSandbox, approval/callbacks,
launchd or reboot behavior. They neither produce a genuine signed Agent/package
nor establish an absolute absence of vulnerabilities. Public macOS availability
remains unsupported pending that qualification.

## Root coordinator readiness and lock release

`check-macos-network-coordinator` is a separate zero-argument Root operation,
without stdin. It uses the existing owned worker supervisor, resource limits,
original outer deadline and process-group fallback. NSS, IOKit and Security work
run in that child; clock checks alone do not interrupt blocked native calls.
The usual limitation for uninterruptible kernel work remains.

The probe captures its budget before account/machine lookup and retains the
original runtime, provision, key, encrypted state, runtime binding and directory
FD witnesses. It explicitly closes Identity, including enrollment/state locks,
before IPC, then rechecks those same witnesses and host/boot through all closes.
It never rebuilds a Source or adopts equal bytes in a replacement inode. This
boundary matters because the daemon's Describe/readiness worker must acquire
those locks itself before it can respond.

The daemon now has a distinct `TEAM.ai.milvago.EDITION.network-readiness` Mach
ingress. Its private RootAuthenticate/RootReadiness requests require Root UID0
and the exact selected Agent policy. There is no App/Agent fallback; AppAction
remains closed to its five existing actions. The first private reply is checked
before challenge words, and the final acknowledgement requires the same full
kernel audit identity and repeated signature/pin verification. The challenge
binds context, selected Agent/App pins, Team, edition and the current boot. This
is historical-context readiness, including after Active expiry, with no App
permission, lifecycle journal mutation or Active window.

The original five-second exchange cap cannot be renewed. A late RootReady reply
is discarded without terminating the daemon; other reply types cannot use this
path. Ambiguous rights still close the process's Mach subsystem. Portable tests
exercise the actual lock-release boundary, original-FD replacement refusal,
clock/host/boot drift, closed roles and worker fallback; SDK26.5 checks compile
CE, Enterprise endpoint and the real Bridge for ARM/Intel. They do not execute
native signatures, Mach, APFS, AppSandbox or launchd.

## Independent Root job publication and startup

The installer now publishes `ai.milvago.EDITION.network-lifecycle.plist` as an
independent third job, using the selected installed Agent (the private Bridge
for Enterprise) with the single argument `coordinate-macos-network`. Root/wheel,
fixed streams, working directory and umask are explicit. Both lifecycle and
readiness Mach names are declared. This follows Apple's
[launchd job model](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html);
its actual behavior still needs native qualification.

The historical Agent/Maintenance bundle, receipt arrays and withdrawal order
remain exactly two roles. Root has separate `network-job.*.json` journals binding
runtime V2, selected pins, release, preparation, original two-job publication and
the LaunchDaemons directory. Exclusive stage creation and promotion retain the
original inode witness. A prepared stage/final can resume; an unjournaled stage,
foreign file, alias, unsafe mode or equal-byte replacement is preserved and
refused. No matching file is adopted merely from its contents.

Full installation and standalone startup both capture the original directories,
records, executable FD and admission/policy/TLS/component budgets under Source.
They close Source AND any initial enrollment holder before bootstrap or IPC.
A separate leased exclusive startup lock serializes these finalizers; the daemon
never acquires it. No new Source renews installation authority after the boundary.
The same original witnesses, host/boot and budgets guard effects and final closes.

`network-start.intent.json` precedes bootstrap. A terminal launchctl acceptance
and an authenticated readiness observation have separate records. An uncertain
Pending bootstrap is probe-only on retry, never submitted again. Every successful
invocation needs a fresh pinned Root response, even with cached readiness bytes.
The final guards retain either the exact acceptance inode or its original absence,
including after the last native callback. A different boot/runtime or ambiguous
journal requires reconciliation; it cannot silently reset the transaction.

Root stays available during ordinary two-job retirement so the App can complete
Retire/Validate/Settle. Readiness is not App permission or proof of global loaded
job/process/Provider/flow/App absence. Final Root shutdown and removal of trust,
data or accounts still require a separate authenticated quiescence chain.

Portable transaction tests cover full and initial installation, startup/retry,
five publication interruption points, exact FD custody and callback races in both
editions. SDK26.5/min15 compilation checks cover CE, the actual commercial endpoint
and private Bridge on ARM/Intel. These checks do not execute macOS launchd, Mach,
Security, APFS, account APIs or AppSandbox, and do not produce a signed installable
Agent/package or establish an absolute absence of vulnerabilities.

## Supervised retired-process observation

`check-macos-retired-processes` is a separate zero-argument Root command with no
stdin. The existing supervisor owns its worker, original deadline and process
group fallback. Its successful exit is a bounded registry/process observation, never a
Root stop, global configuration/custody absence attestation or cleanup permission.

Before IPC it requires the actual retirement archive, current-boot administrative
request, original Root job publication and an explicit **Retirement Observed**
journal for the same context and boot, no remaining known activation owners,
and no untracked journal history. A generic Settled record, retiring plus no
pending request, or an old containing App is not enough: a fence may preserve an old Activation or no request at all. The command
retains original runtime/provision/key/state/binding, preparation/retirement/admin
and Root publication records, lifecycle record, directory and Agent executable
FD witnesses. Identity closes both Store locks before the authenticated Root
readiness exchange and inventory. No fresh Source renews the observation budget.

The native adapter obtains owned task-name rights through public
`task_name_for_pid`, reads the complete kernel `TASK_AUDIT_TOKEN`, passes all32
bytes to Security's audit guest selector, then rechecks the same retained task
right/token. It does not synthesize an audit token from PID/UID data. Native MAC
permission failures, process exit/exec, unknown signing errors or changing lists
refuse the observation. Only explicit unsigned-code status is classified as Other;
both real and effective service UID remain busy regardless of signing identity.
The selected edition's signing-identifier namespace is conservatively busy even
for a different signer or an unrecognized role/version.

Exactly three Root instances may be excluded: this worker, its selected-Agent
supervisor and the authenticated coordinator from the dedicated readiness
channel. Each exclusion requires the exact full audit, both UID0 and the current
selected Agent signing policy/process digest; UID0 or a matching CDHash alone
cannot exclude another process. PID1 with an Apple requirement is a positive
control, and every exclusion must appear. PID0 is explicitly kernel-only. Two
bounded sorted passages must agree on every observed process/audit/UID/class.

The PID input uses a C shim compiled against the SDK's `struct kinfo_proc`, not
copied sizes/offsets. It uses `sysctl(KERN_PROC_ALL)` and discards the entire buffer
on any error, including ENOMEM with zero returned length after partial copyout.
There is no fallback to `proc_listpids(ALL)`: XNU's implementation can silently
saturate its internal nprocs+20 buffer. See Apple's
[proc_listpids implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/proc_info.c)
and [sysctl process handler](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_sysctl.c).
`proc_iterate` and task-name access are described in Apple's
[process source](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c);
the [task-info source](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/task.c)
explains the task-name audit-token path. These source traces do not qualify actual
behavior on supported macOS releases.

The original monotonic, continuous and UTC limits remain in force, including
AFTER all checked closes. Exact UTC30s and rollback are refused. Only pure clock
checks run after the last filesystem/signature/host callback and closes.

The owner-history combined suites execute74 cases per edition: 16 inventory
cases including the C shim's12 API/layout scenarios, 9 Root process-observation
fixtures, 21 Root coordinator fixtures, 17 protocol cases and 11 owner/history
projection cases. The first CE74 precedes only an added worst-JSON footprint in
one owner case; the later CE11 subset verifies that footprint without replaying
the closed combined campaign. EE74 includes it. The commercial profile compiles
all three actual Enterprise features. The previous four unsigned App recipe
graphs with31 C and15 builder cases retain their earlier source epochs; their
C/ObjC files are unchanged in the owner-history step and were not rerun.
Six SDK26.5/min15
CE/commercial endpoint/private Bridge ARM/Intel graphs compile the native path.
The prior24-case and19-supervisor receipts retain their original source epochs;
the supervisor itself has not changed in this step.
No native task-name rights, sysctl visibility, Security, launchd, suspension, APFS
or complete OS qualification is acquired by those runs. Churn, zombies or policy
denial can make this command unavailable. The passages are time observations,
not an atomic/durable process freeze or a guarantee about future launches.

Global Provider/flow/App/multiUID configuration and custody settlement, final Root
shutdown, update/uninstall recovery and trust/data/account cleanup still need the
remaining authenticated chain and native qualification. Neither the App
observation nor this process check substitutes for those requirements. Public macOS availability
and genuine signing/package delivery remain unqualified.

The containing App now sends the distinct, ticketed `ObserveRetirement` action
only after its state reaches Removed, its final preference/property checks have
completed, and its original retirement identity is rechecked. Failed operations
retain generic Settle; reboot or uncertainty retain quarantine. An observation
failure has no fallback to generic settlement. The native client requires an
authenticated Root ACK for the exact ticket, boot and Retirement operation before
releasing its local reservation. That ACK has no activation TTL or permission.

Root retains the current administrative request and original witnesses throughout
this transition. The journal records Observed only for a pending Retirement in
Retiring mode, bound to the exact authenticated App audit/process, ticket, boot
and installation context. An exact Observed retry is idempotent; generic Settle
cannot downgrade it, and an old Settled record cannot be upgraded in place. A
fresh Retire replaces the prior observation with Pending, so another successful
observation is required. A lost ACK still quarantines the App client; this does
not add recovery of a crashed owner's outstanding request.

This is the selected containing App's authenticated report about its own local
OS observations. Root now independently repeats the extension-registry query,
as described below, but not a global per-user preferences inventory. Apple's
saved-configuration view is scoped to the calling App. It is neither global
multi-user configuration/Provider absence nor atomic process/flow quiescence,
future-launch exclusion, a durable removal proof or cleanup authority. Genuine
signing, native callbacks, recovery and the remaining lifecycle still require
qualification. Old binaries/journals have no permissive fallback for the new
transition; matched Agent/App delivery and fresh checks remain necessary.

The private lifecycle journal now uses schema2 for new history. It records a
sorted set of at most32 `(effective UID, local GeneratedUID)` activation actors,
as well as the exact owner of the outstanding request. Root derives UID from
the authenticated Mach peer and looks up only UID, GUID and node in
`/Local/Default`, with a two-result ambiguity cap and no partial query results.
The selected App's exact process and code are checked again after the directory
call; later guards compare the complete caller, including the owner GUID.
The existing managed-Root App role remains supported as UID0. Dedicated Root
readiness carries no App owner and performs no human-account lookup.

The owner is durable before an Activation grant can escape. Generic settlement,
failed or lost delivery, expiration and reboot do not remove the entry. Only an
exact `ObserveRetirement` removes that request owner's pair. A second account
incarnation with the same numeric UID adds another pair and cannot erase the
first. The set never evicts an entry to admit a new owner. Complete canonical
state encoding must fit4096 bytes before a grant, in addition to the32-owner
bound; maximum UID/audit/revision and byte footprints are covered separately.

Schema1 remains byte-exact and readable, but its single request cannot reveal
all earlier owners. Its next mutation records `untracked_history=true`; no
normal grant, settlement, fence or observation clears that flag. The process
check rejects schema1/untracked history and any known owners that remain, even
if the latest App has reported Observed and no process is running. This prevents
turning an empty reconstructed list into an unsupported completion claim.
A new journal's tracked history describes only its own authorized grants, not
all preexisting, MDM, other-App, user/session or OS configurations. A missing or
ambiguous local GUID refuses the App operation; directory caches, account
changes and nonlocal/mobile/managed identities still need native qualification.

This step keeps the Root coordinator running. A final fence or shutdown would
remove the channel other users need for withdrawal. Recovery of a crashed
owner's pending request, reconciliation of untracked/retired account history,
independent OS discovery, final Root retirement and cleanup remain required.
No owner map or empty set is global configuration-absence or cleanup authority.
The directory API used by this source is Apple's
[bounded OpenDirectory query](https://developer.apple.com/documentation/opendirectory/odquerycreatewithnode(_:_:_:_:_:_:_:_:_:));
its native behavior has not been executed in these portable tests.


## Terminal administrative barrier

`seal-macos-network-lifecycle` is a one-shot Root command with no arguments or
stdin. It uses the existing bounded installation supervisor and retains both
installation locks until the private journal publication is durable. No new
App Mach action or wire privilege is introduced.

The command requires the current-boot administrative Provider retirement request,
an exact current-boot Observed retirement, an empty tracked-owner set and no
untracked history. It publishes schema3 `sealed` while retaining the original
context, request, actor, ticket, boot and history, with one revision increment.
Schema1/2 retain their byte-exact representation; schema3 is valid only for this
terminal state. All App grant, validation, settlement and observation mutations
then refuse. Status and Root readiness remain observational and available.

An exact staged seal can resume on the same boot, without a new grant or inode
adoption. A foreign or prior-boot pending seal is retained and refused for later
explicit reconciliation. A completed seal remains closed across reboot; it does
not refresh the original App observation or authorize cleanup on the new boot.
There is no automatic unseal or reset. Repeated same-boot sealing is durable and
idempotent. Immediately before rename, the transaction rechecks the original
current/staged names after the final host observer, then checks the original
budget without another host callback.

This barrier closes the coordinator's future App mutations only. Previously
admitted OS operations, preexisting/MDM configurations, other users and future
application launches still require independent authenticated reconciliation and
custody/quiescence checks. The coordinator stays running; sealing does not stop
processes, uninstall extensions, remove trust, files or accounts, or prove global
absence. The complete final shutdown/cleanup/recovery workflow and native signed
qualification remain unfinished. Do not use an empty owner ledger or a successful
seal as permission to remove installation material.


## Independent Root extension-registry observation

The actual `check-macos-retired-processes` path now queries the SystemExtensions
registry before and after its process survey. It uses the public structured
`propertiesRequestForExtension:queue:` API for the fixed edition's Provider
identifier, from real/effective Root, under the original installation witnesses,
boot, monotonic deadline, continuous cap and UTC end. Both installation locks
remain released during these independent OS observations. Source or clock failure
closes the original call; a second query cannot renew its lease.

Only a nonnil empty NSArray returned for the exact original properties request
can mean registry absence. Presence, awaiting approval/removal/reboot, nil, an OS
error, missing entitlement, an unexpected delegate event or timeout refuse. This
route never calls NSApplication, activation or deactivation APIs, or requests a
human decision. It does not invoke systemextensionsctl or parse diagnostic text.

Async delegates own native state only; no Rust lease pointer crosses into a
callback. The synchronous wait checks the original lease at most every50ms and
after completion. An atomic slot is claimed before checking its sticky poison.
Local refusal and actual OS completion are separate facts. An abandoned pending
request poisons future queries in that process, even if its terminal callback
races after the timeout decision. Teardown releases the slot exactly once.

The C state/gate primitives are used by the real delegate and portable adversarial
fixture. Root fixtures use explicit stand-ins for the OS query and exercise both
query positions, original file replacement, boot and clock drift. Native callback
ordering, true signing/entitlement requirements and the complete macOS matrix still
need qualification. No genuine Agent or signed package is produced by compilation
checks. This registry observation is distinct from all-user network preferences,
MDM configuration, flow custody and future-launch freeze; it grants no Root stop,
trust/data/account removal or complete-uninstallation authority.
