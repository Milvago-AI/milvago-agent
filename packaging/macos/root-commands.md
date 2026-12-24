# Root installation command supervision

This is an internal implementation contract. macOS installation and native
runtime qualification remain incomplete; it is not an installation recipe.

The Root installation APIs used by the Community endpoint and Enterprise
endpoint/Bridge command dispatches supervise one separate execution of the
same installed executable. The executable and its ancestors must pass the
existing Root-owned, non-writable path and ACL checks. The retained file identity
is checked again around spawn. These checks do not constitute code-signing
attestation or authorize a genuine build or package.

`bootstrap-macos-installation` composes the initial producers under retained locks.
`install-macos-agent` connects that bootstrap to preparation, publication and
startup; its [complete transaction contract](complete-installation.md) defines
the closed nested input, original budget and qualified limits. Both are internal
commands; their existence does not establish a qualified installer or release.
The native complete command now retains a fixed external package and performs
its [private initial delivery](first-install-package.md) after bootstrap, before
finalization. The package must not prepopulate the final directory transaction.

`retire-macos-service-jobs` records the terminal acceptance of the two fixed
job-retirement requests under a retained historical Identity. Its
[retirement contract](service-retirement.md) defines the boot-bound journals,
activation marker, ambiguous retries and subsequent lifecycle work still required.

`unpublish-macos-service-jobs` withdraws the two discovery plists for later boots.
`authorize-macos-provider-retirement` publishes a current-boot removal request for
the containing app without changing the historical retirement archive. Neither
command proves current job/process absence or permits trust, file or account
deletion. Their boundaries are defined by the same retirement contract.

`check-macos-network-coordinator` and `check-macos-retired-processes` observe
the installed lifecycle through their retained identity and bounded native
workers. `seal-macos-network-lifecycle` records a terminal retirement state;
it is not permission to remove arbitrary files or accounts. Their
[retirement contract](service-retirement.md) describes the separate evidence.

`freeze-macos-network-coordinator`, `reconcile-macos-frozen-quota` and
`migrate-macos-network-coordinator` perform the distinct freeze, existing-quota
reconciliation and same-release successor phases.
`repair-macos-network-selection` explicitly authorizes recovery of an exact
staged selector whose original receipt is missing. It creates a separately
bound repair journal, preserving the selector and quota. Ordinary migration
still refuses that gap. All four commands take no arguments or stdin; the
[coordinator contract](coordinator-migration.md) defines their retained proofs,
retry behavior and limits. None authorizes a different executable or release.

`prepare-macos-campaign` takes no arguments or input. On an enrolled Mac it
reads the service’s staged offer and confirms the offer and the signed runtime
with the enrolled server. It verifies the package under the enrolled Developer
ID team, checks the Apple Installer receipt and imports the 60 payload files
for this Mac’s architecture. The maintenance job uses the executable preparation
receipt to decide when to run this work. Service activation still requires a
subsequent release transition.

After coordinator publication, the reconciliation pass of `update-macos-release`
verifies the committed release pair, the selected coordinator and the original
job and provider retirement records. It records their witnesses in the private
`release-activation.intent.json` file. A retry checks those records again
before promoting a complete pending file. The intent binds the private
operation directory. Reconciliation archives the six private retirement
records there in order, verifies their identities, and resumes after the last
durable rename. It then archives the two public retirement requests. A fresh
reconciliation verifies the committed state and moves the final public fence
to the same directory. On the next invocation the installed successor checks
all nine witnesses before starting services with the existing enrollment.
The development package provides a system launchd job that invokes the
installed update supervisor every 60 seconds. After ordinary startup succeeds,
a separate invocation takes the supervisor lock and archives the predecessor
executables. A private receipt identifies the transaction until the last
rename, allowing a later invocation to finish an interrupted archive. Native
registration, restart and two consecutive unattended releases still require
qualification.

`repair-macos-service-start` runs from the successor package’s verified helper
on a previously enrolled Mac. Its standard input is the successor’s public
runtime request, limited to 16 KiB. It checks the accepted predecessor agent,
the installed package version and the signed pair before resuming the original
service startup under the existing enrollment locks. A fresh enrollment uses
the initial installation transaction.

For a combined Enterprise package, startup repair requires both the
`ai.milvago.commercial.initial-suite` and
`ai.milvago.commercial.initial-suite.collector` Apple receipts on the
startup volume. Both must match the package helper version and their
respective staging locations. An earlier standalone receipt may coexist.
A missing component, an equally recent or newer standalone receipt, or a
change during observation stops repair. For a standalone package, the
edition's `initial-payload` receipt must match the helper version.
These checks cover the deposited package only. They neither replace the
signed runtime and helper checks nor upgrade or activate the collector.
For update campaigns, the private cache verifies a new download under
`.campaign-partial.pkg` before renaming it to `campaign-package.pkg`.
Installer accepts only the latter name. The same Apple signature and
Gatekeeper checks apply when the cache is reused.

On Enterprise, the updater reads the full set of package receipts before
staging and checks it again after confirmation of the offer. It also checks
the member list of the authenticated package against the installed package
type. A combined installation requires both payload.pkg and collector.pkg.
An older standalone receipt cannot select a bridge-only update. The combined
package can reach the private cache, but the campaign stops before submitting
it to Installer. Coordinated service handoff and rollback remain pending.
The standalone path rechecks receipts before submission and requires the
standalone receipt of the target version afterward.

After a reboot, the repair helper authenticates the original agent receipt against
the enrolled preparation and published launchd files. It probes the signed agent
on the current boot. If launchd already loaded maintenance before the installer
recorded its startup, the helper checks its system label, executable, arguments
and authorization, then registers it again from the verified plist. The new
maintenance intent binds the original agent acceptance. The helper stores
this intent and the actual bootstrap boot in a private directory identified by
that acceptance. The 0.8.22 parent can still authenticate its original startup
records during the exchange. When the successor prepares the executable, it
checks that any repair journal is complete and bound to the installed jobs.

For a one-time migration, the installed predecessor accepts the successor's
public runtime request with `prepare-macos-release-transition`. Then invoke
`prepare-macos-release-executable` from the deposited successor package. That
helper reads the existing admission, imports its fixed package payload and
prepares the handoff and executable. This invocation uses closed stdin and
keeps the enrolled identity and the original admission throughout. From the
installed agent, the same command follows its usual staged-source path.
The predecessor remains responsible for initiating the live release exchange.

`prepare-macos-release-transition` takes no arguments and reads at most 16 KiB
of a signed prospective release manifest from stdin. Its [admission contract](release-transition.md)
retains the old locked Source, installed Agent and original policy budget; it
records expected candidate metadata without installing or executing it.

`import-macos-release-artifacts` takes no arguments and reads a bounded binary
packet from stdin. It creates the fixed private source tree, validates every
file and the native signed artifacts, then records the imported receipt required
by staging. Its [release contract](release-transition.md) defines the closed
60-file format, original budgets, refusal of partial imports and complete retries.

`stage-macos-release-transition` takes no arguments or stdin. It combines the
retained admission, independent native input/output readers and the private
60-file copier, then records a durable complete staging receipt. Complete
retries validate the original objects and repeat durability barriers. Partial
or unreceipted trees are preserved and refused. The same [release contract](release-transition.md)
describes its bounds and the packaging, active-selection and handoff work
still required; staging does not activate code or reset a quota.

`prepare-macos-service-account` takes no arguments. It reads at most 256 bytes
of JSON on stdin, with exactly `schema: 1`, a positive 31-bit `uid` and `gid`.
It runs after the fixed protected directories exist and before runtime, enrolled
state or service resources are published. Root must reserve these numeric IDs
for the service across the managed machine's identity sources; this command does
not allocate IDs or establish their permanent global ownership.

The creator targets only `/Local/Default` and the compiled edition's fixed
`_milvago_<edition>` user and group. A synchronized Root-private intent records
the machine, numeric IDs and two original random GUIDs before native creation.
It creates the empty group, then the user with `/var/empty`, `/usr/bin/false` and
exactly `;DisabledUser;` authentication authority. Creation attributes are closed
and contain no password or credential. OpenDirectory creates and synchronizes
the records; all subsequent admission still requires the actual profile.
[Apple record creation](https://developer.apple.com/documentation/opendirectory/odnodecreaterecord%28_%3A_%3A_%3A_%3A_%3A%29?language=objc)
[Apple authentication authority](https://developer.apple.com/documentation/opendirectory/kodattributetypeauthenticationauthority)

Before each create, inspection checks local names, IDs, GUIDs, primary-group
references and membership. It also checks both NSS name/ID resolutions for the
user and group, and requires the effective supplementary-group result to contain
only the intended primary GID. Empty requires absent principals; the group-only
stage requires only the matching group; complete requires both exact identities.
Resolution errors, foreign records or inconsistent observations are refused.
The supplied original deadline is checked through the native creator.

An uncertain native result retains the original private intent and whatever
native state remains. Explicit retry can continue from the matching original
group or pair, without creating new GUIDs or rewriting existing records. It
resynchronizes retained intent before effects and writes a separate exclusive
completion after the full pair is observed. Partial, replaced, linked or
noncanonical journals require reconciliation. A late receipt write/sync/close
failure may leave a partial or complete private file. The checked public runtime,
anchor, state/service/job/TLS paths and runtime/enrollment/preparation journals
must remain absent. The runtime producer independently verifies the actual
account and now also retains both complete creation journals when either name
exists. Its private schema 2 binds their original witnesses and rechecks them
through publication and later Root bindings. Legacy schema 1 requires both
names to remain absent. The [runtime contract](runtime-preparation.md) describes
the synchronization and original pre-input budget; no receipt alone supplies
execution authority.

The earlier account-creation campaign passed 266 Rust executions and nine compilation graphs over
17 current profiles. Twelve creation/journal cases pass per edition with a named
native-directory stand-in; fourteen profile cases cover the closed attributes
and NSS stage gate. Existing bound-preflight and preparation/startup regressions
also pass. Six Mac ARM/Intel entry graphs include Safari with SDK26.5/minimum15;
Windows and the actual Enterprise Bridge Linux graph also pass. Three failed
preliminary runs are excluded: visibility errors, then two unprotected-fixture
runs. No native account was created. Real OD/NSS cache convergence, unavailable
or changing directories, globally reserved IDs, credentials/authentication paths,
crash durability and the OS matrix remain unqualified. Scoped clean reviews do
not guarantee that every vulnerability is absent.

`prepare-macos-service-layout` takes no arguments or stdin. It prepares the actual
edition-specific service resources under the existing enrolled Source, account
GUIDs and original deadline. Its [filesystem transaction](service-layout.md)
publishes one complete directory and preserves ambiguous leftovers. It does not
create the account, install executables, load a job or activate the proxy.

`prepare-macos-service-jobs` takes no arguments or stdin. It publishes the two
fixed [service job documents](service-jobs.md) under the edition directory using
the enrolled Source, account GUIDs and original deadline. The actual service's
startup reader requires this matching bundle. Preparing it does not install a
LaunchDaemon or grant permission to execute its programs.

`install-macos-service-binaries` takes no arguments or stdin. It performs
[fresh fixed Agent/Verifier placement](binary-installation.md) from private
nonexecutable incoming files, under still-valid signed release and policy
authorizations, with native inspection before and after publication. It activates
no process or job. Its new128MiB file ceiling never raises a tighter caller limit;
the older operations keep their64MiB ceiling.

`install-macos-review-bundle` takes no arguments or stdin. It performs
[fresh complete Review placement](review-installation.md) from the fixed private
four-file tree, with source and installed native signature/resource inspection.
The app remains private through rename and needs a second pure lease before
exposure. It loads no user job. Its128MiB ceiling also preserves tighter caller
limits; the other operations remain64MiB.

`install-macos-application-bundle` takes no arguments or stdin. It performs
[fresh complete App/Safari/Provider placement](application-installation.md),
with retained native admissions and an exclusive operational expected-input
publication. The App consumes this input and rechecks before OS requests. This
provides no OS approval or native qualification. Its128MiB ceiling preserves a
tighter inherited limit.

`install-macos-components` takes no arguments or stdin. It directly coordinates
six actual producers: binaries, Review, application, service resource layout,
prepared jobs, then the fixed discovery pair. One Source owns the original
registration/enrollment locks throughout; retained phase calls never reload it
or close those locks. Release and policy UTC/monotonic deadlines are captured
once, constrain every phase, and are checked again after all closes. The same
original30-second Source budget, CPU30, supervisor40 and fallback45 remain.
Its128MiB ceiling never raises inherited limits; it requires at least16KiB of
inherited per-file allowance before any effect.

The component coordinator requires globally fresh destinations, including the
otherwise resumable service layout. Root600 intent binds the full v2 release,
original source and fixed order. Each successful producer retains its original
private/public journals through its last observer; fifteen original record
identities/bytes are then captured immediately without another callback. A final
native readmission of installed binaries, Review and application, plus layout,
jobs and operational input checks surrounds the Root600 completion publication.
No observer runs after those final native handles close. Failures preserve
partial or complete state without ACK, adoption, deletion, rollback or retry.

The completion kind `macos-component-files` describes these file operations.
Source identity/policy checks alone do not establish published enrollment anchor,
completed credential handoff, live TLS generation or effective system trust.
This coordinator does not create an account, enroll, establish those prerequisites,
load/start services or activate/approve extensions. The actual complete installer,
native account qualification, release/source custody, lifecycle and native qualification
remain required. A completion record or successful exit is not execution authority.

`verify-macos-service-installation` takes no arguments or stdin. Its supervised
Root worker retains the original enrollment/state locks, private Source, public
anchor, current TLS witness and complete installed-code/resource observations.
It checks policy/catalogue freshness and captures the original observation budget.
Historically authenticated installed release data is not a fresh publication grant;
this read-only check never calls the binary-publication freshness constructor.

A private bounded socketpair carries only public requirements, existing service
installation/credential-generation/policy/catalogue digests, native-host scope and
the current generation receipt digest. The Root worker execs one fresh copy of
its same already-authorized executable, byte-identical to the expected installed
Agent. Native installed admission includes the closed Agent entitlement profile;
flags0x12000 alone are not an absence-of-debug-entitlement proof. Signing data
never supplies a general execution permit, build approval or arbitrary path.
The internal child has no argument and accepts only its Root-created unnamed
socket at fd0. Canonical schema1 request/reply frames are bounded8192bytes, bind a
random nonce and request hash, and require exactly one message then EOF each way.

The child reads only public anchor/runtime before dropping Root. It retains its
validated socket0, redirects stdout/stderr to /dev/null, requires one thread and
no extra descriptors, then permanently clears supplementary groups and sets all
service user/group identities. Under those credentials it recomputes actual
account GUIDs/machine/public facts, real runtime/layout/job gates, encrypted
service-state/floor admission and fresh signed inputs. Required native TLS hosts
come from that policy, never the request; all keys are verified from one current
generation after the last callback. Account/public and uncached runtime gates are
checked again. Empty native scope requires no TLS; browser routes never expand it.
The local account reader permits Root or that service's exact real/effective
UID/GID for its closed read-only OpenDirectory queries. It grants no installation
or account mutation authority. Actual attribute access under the native service
identity remains to be qualified.

The child inherits the worker's private session/group, with no new SETSID.
Nested custodie signals only its retained PID before reap; the outer supervisor
still cancels the whole group. A specific async-signal-safe fallback kills that
private group only after proving the Root worker is its leader. Reply facts,
nonce/request hash, terminal0, reap and all child/channel closes precede the Root
Source/TLS/code rechecks. The original30-second and policy budgets survive every
phase and close. The current material certificate expiry also has one captured
UTC/monotonic cap, retained through Source/record closes; it cannot be rearmed. CPU30 is per process; this adds no aggregate CPU/memory guarantee.
The operation keeps a 64 MiB ceiling. Nine operations have a 128 MiB ceiling.

No floor/key/state/journal/trust/service configuration is written. This is a
point-in-time Source-bound observation, not a completed installation, private
completion ACK, account-creation/no-password proof, service activation, trust or
OS approval. Native spawn/thread/FD/OD/Security/APFS/close/cancellation and actual
startup still require real macOS qualification. Partial/legacy lifecycle and the
complete installer remain unfinished; failed workers are never automatically reused.

`prepare-macos-installation` takes a JSON request of up to 2 MiB on stdin. It
coordinates the anchor, service state handoff, policy-scoped TLS material, the
maintenance inlet, five component stages and a service-identity preflight under the original Source
and deadline. It leaves the fixed boot discovery paths absent and writes a
private schema 3 completion record after the final preflight checks.

Repeating this command can also observe an already complete preparation before
boot discovery. It requires both canonical original journals and the same
effective request: edition, release, signed policy/catalogue, native hosts and
ordered upstream-root commitment. It retains the original anchor, credential
handoff, maintenance, TLS and component witnesses, resynchronizes both preparation
journals, and repeats installed admission plus the actual service-identity
preflight. It creates no replacement identity, credential, CA, TLS generation or
component. Missing or inconsistent evidence and discovery publication in progress
remain reconciliation errors; partial preparation is not automatically repaired.

This existing-state branch has a read-only budget with the invocation's original
deadline and current policy/TLS expiries. A historically authenticated release
may be observed after its manufacture authorization expires; that observation
cannot supply the typed grant needed to publish new files. The fresh branch
still requires current release authorization. All branches check their budgets
after closing installed observations, stages and Source.

The scoped retry validation passed 100 Rust executions (50 per edition, including
ten new cases) and nine actual-entry compilation checks. It covers unchanged
journal and TLS generation inodes/bytes, effective request changes, exact-inode
fsync failures, replacement after the child returns, child/native-close failures,
the original deadline and a genuinely expired fixture release whose publication
is still refused. Earlier 42-pass/6-fail and 48-pass/2-fail runs are excluded;
the latter exposed two fixture mistakes corrected before the final campaign.
These are isolated Linux service-UID fixtures and cross-platform compilation
checks. Native OD/NSS, APFS, Apple signatures, Mach execution and complete
installation/lifecycle qualification remain open. A clean scoped review does
not guarantee the absence of all vulnerabilities.

`finish-macos-installation` takes the same bounded request as preparation. It
starts from the already enrolled fixed Source and coordinates preparation,
discovery publication and Agent/Maintenance startup without releasing that
Source's enrollment/state locks or restarting its original deadline of 30 seconds captured before input.
Fresh preparation transfers original witnesses before its producers close.
An existing complete preparation must match the effective request. Partial
preparation remains a reconciliation error.

A present final discovery receipt must reopen successfully; no error falls back
to repair or fresh publication. Otherwise the existing bounded publication
recovery can retain and promote its original journals, plists and staged receipt.
The coordinator retains preparation and publication through startup's last health
check. Existing same-boot startup rules still apply, including no second Agent
bootstrap when readiness reconciles an uncertain attempt. A final close failure
returns an error while preserving completed effects for explicit retry.

When the Agent already has a valid acceptance for the current boot and
Maintenance has no startup records, the standalone `start-macos-services`
command can read the signed policy mailbox before startup. It checks the
published jobs, the original preparation, the Agent acceptance and the mailbox
identity under the installation locks. An empty mailbox leaves the policy
selection to the existing startup path. For a renewal, the installer validates
the signatures, device, installation, revisions, content and timestamps against
the retained policy records. An interrupted attempt can leave a verified current
policy snapshot on disk.

The live preflight and both Agent health probes use the current document
digests. The original preparation still binds the runtime, authority, TLS and
native routing scope. A changed policy revision needs separate reconciliation.
The original Agent acceptance survives a successful retry. This behavior is
on the development branch and requires native qualification for delivery.

Observation has no manufacture authority: a valid completed publication can be
started after the release's manufacture expiry, under current policy, TLS,
installed-code and system authorization checks. New preparation/publication
still requires the typed current release grant. Every TLS observation intersects
both UTC and monotonic caps, including the publisher's cap passed into startup;
an absent later TLS cap cannot erase a prior one. All captured budgets are
checked after observations, proofs, stages, global directory and Source close.

The final scoped campaign passed 258 Rust executions (12 flow, 50 preparation and
67 common cases per edition) and nine production-entry compilation graphs over
15 current profiles. It covers real Linux Root journals and service-UID exchanges
with named native stand-ins. An earlier 66-pass/1-fail missing-command baseline,
a namespace compile failure, an inconclusive combined 61-case SIGKILL, two targeted
TLS-cap red runs and an intermediate 50-case pass are excluded from final totals.
The cap tests tighten observed fixture deadlines; they do not change the host
clock or qualify native clock jumps. Bootstrap acceptance does not prove that
Maintenance executed successfully: its RunAtLoad invocation can encounter the
enrollment lock still held by this coordinator. Native periodic behavior remains
to be qualified. Initial prerequisites, genuine packages, signatures, native OS
matrix, update/uninstall/MDM, system trust and complete installation remain open.

`publish-macos-service-jobs` takes no arguments or stdin. It publishes the
[fixed discovery pair and complete filesystem witness](service-launchd.md) using
the retained Source, original deadline, prepared job identities, completed resource
layout and freshly checked installed binaries. When preparation records exist,
it requires a complete matching preparation and repeats the service-identity
preflight before publication. Repeating this explicit command can resume a
schema 2 transaction with its original recorded files and durable private
journals. Orphans and existing startup attempt records require reconciliation.
The native service and maintenance
startup gates require the complete witness. It invokes no `launchctl`; copying
discovery files does not attest registration or loading.

`start-macos-services` takes no arguments or stdin. It admits the complete
coordinated publication, checks macOS authorization and requests startup of the
fixed Agent and Maintenance jobs. It waits for the enrolled Agent's Mach health
acknowledgement, binds the service's independently measured Facts to the exact
preparation, and validates the kernel sender against the installed UID and
signing pins. The private header-only exchange retains one sender through grant,
commit and final ACK. A matching same-boot pending Agent intention can acquire a
separate schema 2 readiness acceptance without a second bootstrap; its recorded
process digest is historical and each subsequent startup still probes fresh
health. Schema 1 acceptance continues to attest successful bootstrap. Pending
Maintenance, reboot and changed preparation require further reconciliation.
It retains per-job acceptance under the original deadline. The
schema 2 reader retains the original publication journals and files through
authorization, preflight and the durability barrier. The historical complete
schema 1 reader requires the new journal names to remain absent. The
[startup contract](service-launchd.md) defines what can resume within the same boot.

`prepare-macos-review-layout` also takes no arguments. Its stdin is a bounded,
canonical UID selection, independently resolved through NSS and OpenDirectory.
It publishes the [per-user Review resources](review-layout.md), with private
journals and no account creation, impersonation or LaunchAgent loading.

The worker accepts one closed operation name through `--macos-root-worker` and
requires both real and effective UID 0. This internal argument is not an
authorization token. Every operation repeats its original enrollment, account,
GUID, machine, runtime, policy, source and storage checks. Calling this internal
mode directly has no independent supervisor; it is not a supported installer API.

Darwin `posix_spawn` creates a private session and closes ambient descriptors with
`POSIX_SPAWN_CLOEXEC_DEFAULT`. It clears the environment and uses only
`PATH=/usr/bin:/bin`, `HOME=/var/empty`, `TMPDIR=/var/empty`, `LANG=C`, with working
directory `/`. Stdout and stderr are `/dev/null`. Only
`prepare-macos-service-account`, `prepare-macos-runtime`,
`repair-macos-service-start`, `prepare-macos-release-transition`, `import-macos-release-artifacts`, `import-macos-provision`,
`import-macos-upstreams`, `refresh-macos-tls-policy`, `prepare-macos-review-layout`,
`prepare-macos-installation`, `finish-macos-installation`,
`bootstrap-macos-installation` and `install-macos-agent` inherit stdin; their
existing bounded parsers still apply. All other commands receive `/dev/null` as stdin.
There is no shell, supplied executable path, inherited proxy configuration or
new nonroot spawning permission.

The parent requests termination at a 40-second deadline. It observes its exact
child with `waitid(WNOWAIT)`, kills the owned private process group before reaping
the leader, and waits for that leader's terminal status. It never signals a PGID
after losing child custody. Failure, signal termination, timeout or uncertain
cleanup is a reconciliation error. Existing durable operation records remain
authoritative for reconciliation. Repeating a command follows only the bounded
data or filesystem recovery rules documented for that command. Uncertain live
service requests require startup reconciliation.

The [current TLS policy intake](tls-policy.md) explicitly permits an exact,
independently verified data replay, including repeating its synchronization
barriers. This exception updates signed policy data only. It does not authorize
repeating enrollment, issuance, import, profile publication or credential effects.

The worker lowers CPU time to at most30 seconds, per-file size to64MiB by
default and128MiB only for release import/staging, binary, Review, application,
component placement, coordinated Preparation, post-enrollment Finish and complete
initial-to-startup installation,
descriptors to1024, and core size to zero. It never raises a tighter inherited
limit. Renewal and the two maintenance operations require at least 256 inherited
descriptors. Renewal closes public writers after synchronization and retains
their metadata for later identity and byte checks. The maximum 256-upstream
maintenance fixture runs under an unchanged soft limit of 256. Other operations
still require at least 1024: the supported maximum manual TLS import retains 514
public writers and 32 private writers, plus source and staging descriptors.
A 45-second alarm after worker initialization provides a fallback if the parent dies.

When a campaign is due, the registered maintenance or release supervisor may
raise its own default soft descriptor limit from 256 to 1024 before spawning
the update worker. It preserves and rereads its inherited hard limit. This
requires a root process started by launchd, the installed executable, the fixed
arguments, and the current PID in the matching system job. An insufficient
hard limit or another soft limit below 1024 prevents the update. Direct CLI
workers keep their inherited limits. No system-wide limit is changed.

These are not hard end-to-end wall, memory, disk-total or process-count ceilings.
Executable lookup, spawn and native filesystem/system calls can block; killing a
process does not prove that an uninterruptible kernel operation has stopped.
Cleanup can outlast the request deadline. Root is exempt from XNU's NPROC limit.
The worker is trusted Root code, not a sandbox against a compromised Root process
or a worker escaping its session. Parent termination does not run Rust Drop;
the fallback alarm starts only after worker initialization. Native spawn,
Security/OpenDirectory/APFS behavior, termination races and installer recovery
still require isolated native qualification. No host configuration is changed
by the source and cross-compilation checks.

Public references: Apple's [spawn API](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/posix_spawn.2.html),
[public Darwin spawn flags](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/spawn.h),
[wait semantics](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/wait.2.html),
and [resource limits](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setrlimit.2.html).

The source wires `renew-macos-tls` as a no-argument, no-stdin supervised
operation. Its [renewal data protocol](tls-renewal.md) permits bounded data
reconciliation and retired-generation cleanup under a fresh Source. This
installed lifecycle has scoped portable validation; native qualification remains
incomplete. The command table and
data receipts do not establish macOS support, installation completion or trust.

`prepare-macos-tls-maintenance` prepares the narrowly delegated signed-data inlet;
`maintain-macos-tls` independently verifies its documents and refreshes policy data.
It invokes renewal when the verified scope calls for TLS. With empty scope it
checks that TLS material and renewal stages are absent. Both commands take no arguments or stdin.
The [maintenance protocol](tls-maintenance.md) keeps one Root identity, its
descriptors, locks and original clock across both steps. The separate periodic
job in the unverified service plan is not installed or loaded by these checks.
