# Prepared service job documents

This is an internal implementation contract. A complete macOS installation,
native job loading and signed delivery remain unqualified.

`prepare-macos-service-jobs` is a supervised Root command in the Community
endpoint, Enterprise endpoint and actual Enterprise Bridge. It accepts no
arguments or stdin. The account must already exist. The enrolled Root Source,
runtime pins, both account GUIDs, machine, locks and original deadline remain
bound through preparation and final acknowledgement. The current signed-policy
budget is checked after closing the Source. The command creates no account,
installs no executable, changes no trust and activates no proxy.

Before creating its intention, the command now verifies the
[actual installed Agent and Verifier](installed-binaries.md) against the complete
retained signed release. Protected descriptors remain held and checked through
publication. Native signing and full-byte inspection repeat before the final
job-bundle recheck and acknowledgement. An unavailable or failed native check
refuses preparation; portable fixtures cannot authorize this production path.

The producer publishes one fixed directory:
`/Library/Application Support/Milvago/<edition>/service-jobs`.
It contains `agent.plist`, `tls-maintenance.plist` and `publication.json`.
The directory is Root/wheel0755; its files are Root/wheel0644, regular,
single-link and bounded. The separate `installation/service-jobs.intent.json`
is Root0600. It binds the authenticated Source and complete bundle commitment.
The public receipt identifies the published directory and commitment. Neither
record authorizes execution or proves that launchd accepted anything.

The job dictionaries match the independent `macos-service-plan.py` renderer.
The Agent uses the edition's fixed protected binary and state paths, dedicated
account, existing browser socket key and five fixed Mach services. The TLS
maintenance job uses Root/wheel, `maintain-macos-tls`, RunAtLoad and a60-second
schedule. Both use `/dev/null` streams and fixed values; there are no environment,
WatchPaths or global resource-limit keys. XML text is escaped and booleans,
integers, arrays and dictionaries retain their plist types. Python is used only
by a sandboxed test oracle; the native runtime adds no Python dependency.

The installation-health Mach service shares the Agent's installed App Group
namespace. Its receiver starts only after the activated browser listener is
validated. The Root startup operation uses a private send-once reply right,
the kernel sender audit and the Agent's exact installed signing pins to admit
its readiness acknowledgement. The existing health handler must report the
compiled release, edition and enrolled state. The [discovery and startup
contract](service-launchd.md) describes the remaining reconciliation scope.

The fixed stage is `.service-jobs.pending`, outside launchd discovery directories.
A durable exclusive private intention precedes public staging. Writers are
synchronized and closed before strict retained-FD byte/ACL/Root0:GID0/0644
rechecks. One exclusive directory rename publishes the two jobs together.
The actual consumer's strict checks run again after rename and after the last
observer. The producer also compares the exact publication of this invocation,
including its private-intent digest and directory identity, before returning.

This path is fresh-only. Existing intentions, stages and destinations are
preserved and refused, including an apparently complete prior bundle. There is
no adoption, overwrite, cleanup, automatic retry acknowledgement or rollback
claim. A crash can leave partial staging or complete public data despite a failed
command; the whole installer must reconcile it before continuing.

The actual native `runtime::load` gate now checks the service resource layout and
this job bundle against the same runtime identity before service workers start.
This is a filesystem/configuration observation. It does not establish that the
current process was started by launchd, verify a native signature or attest a
complete installation. Root can still change protected data after an observation.

This preparation writes no file to `/Library/LaunchDaemons` or
`/Library/LaunchAgents` and invokes no launchctl. A separate supervised
[`publish-macos-service-jobs`](service-launchd.md) now publishes the fixed
discovery pair and complete witness. Native service startup additionally requires
that witness. Publication does not prove that launchd loaded either job. Complete
artifact/signature custody, account creation, native job loading/recovery and
qualification, user login lifecycle, update/uninstall/MDM and native OS/hardware
qualification remain required. Scope-specific tests and clean source
reviews cannot guarantee the absence of every vulnerability.

Historical validation before installed-binary integration:296 Rust cases (148 per edition:14 job
publication/reader cases,15 TLS-profile regressions,118 ordinary cases and one
actual-service parent),70 separate Python plan cases and nine actual-entry
compile graphs. The service parent retains its three layout scenarios and adds
five job-reader scenarios under real service credentials with no effective,
permitted, inheritable or ambient capabilities. The ordinary suite includes an
independent plist parser/oracle per edition. An observed12-pass/1-fail late-mode
regression preceded its fix; that earlier source and the initial compiler failure
are excluded from the final296. These are bounded offline Linux tests and
SDK26.5/min15 Mac cross-checks, plus Windows/Linux compilation. They do not
qualify native launchd behavior or an installable Agent.
