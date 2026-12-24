# Unverified service preparation

`scripts/macos-service-plan.py` accepts a bounded JSON object on standard input
and writes a deterministic preparation plan to standard output. It never creates
an account, writes an installed file, loads launchd, changes a global limit,
modifies trust, or activates the network extension. Its only public entry points
for consumers are `render(input_bytes)` and `verify(input_bytes, canonical_bytes)`.

Input fields are exactly `schema` (1), `edition` (`community` or `commercial`),
`release` (canonical three-part version, each component at most 65535), `team_id` (ten uppercase ASCII letters
or digits), `service_uid` and `service_gid` (positive 31-bit integers). These are
requested identities, not observations. The future installer must independently
bind them to the reserved source release, genuine signed artifacts and actual OS
account. Syntactically valid data alone cannot authorize installation.

The plan includes Agent and TLS-maintenance LaunchDaemon XML, protected directory requirements
and empty broker lease files. The job invokes the edition's executable from its
root-owned `bin` directory with `service` and the exact private `state` directory.
The signed `milvago-code-verifier` is required beside that Agent executable; its
exact path is listed separately so the installer cannot substitute a search path.
It advertises five fixed Mach services and the browser socket
under the exact key used by `launch_activate_socket`. It does not advertise the
private review socket. Resource-limit keys are absent: the Agent performs its own
process-local descriptor initialization before starting workers. The browser
socket uses `<edition>/service/agent/<channel>.sock`; the channel key is unchanged.
The service retains the prepared directory while requesting its socket from
`launch_activate_socket`. launchd may create the leaf during activation. Only
then does the service admit a listening Unix descriptor bound to the exact path
and the published socket's expected type, owner and mode. It never requires a
pre-existing leaf and never substitutes an ambient descriptor or environment
fallback. Installation health is announced only after these checks.
The kernel can retain launchd's internal bind address after publishing the
socket under the installed pathname. A bounded startup challenge therefore
proves that a connection to that exact installed path reaches the activated
descriptor: 32 bytes of OS entropy, the service's kernel peer UID, at most
64 accepted connections and one absolute second. No browser request is served
during this check. A pathname string from `getsockname` is not endpoint identity.
Clients retain the protected installation directory, require a root-created
listener and recheck the socket's protected metadata and inode after connecting.
Darwin does not implement the `SO_ACCEPTCONN` query through `getsockopt`.
The Agent instead reads its own descriptor with `proc_pidfdinfo` and the SDK's
`socket_fdinfo` layout to require an actual listening Unix stream. It does not
call `listen` to turn an untrusted bound descriptor into an accepted listener.

The private review endpoint and flow slots use the same edition's `service/run`
and `service/flow-service` directories. No browser traffic is routed through the
application proxy by this preparation.

The fifth service, `<team>.ai.milvago.<edition>.installation-health`, carries a
header-only readiness request from the Root installer. The Agent checks in after
validating its activated browser IPC listener. The installer authenticates the
actual replying process through its kernel Mach audit trailer and installed
signature pins. The [startup contract](service-launchd.md) defines the readiness
predicate and the native qualification still required.

The actual Root `prepare-macos-service-jobs` producer now renders the same two
job dictionaries from the installed runtime pins and observed service account,
and publishes them under `<edition>/service-jobs`. The actual service startup
reader checks this immutable bundle. See [the fixed job contract](service-jobs.md).
The Python renderer remains an unverified preparation tool; it grants no
publication, signature, installation or job-loading authority.

The [service-layout command](service-layout.md) now creates the 36 service-resource
directories and 17 empty leases through an exclusive, single-directory publication.
The plan's four foundation directories and executable `bin` remain separate
responsibilities. Rendering the plan does not run that command or verify its
filesystem result. The service verifies the real layout and runtime pins at startup.

The separate `installation` and `installation/registration` directories stay
root-owned `0700`. The root publisher reads its provision and encrypted Store
there. They are never changed to the service account's ownership; the service
requires a distinct, filtered state handoff.
The plan describes `state` in `service_state_handoff`, rather than creating an
empty directory. Only the journaled fresh Store transaction may create it; an
existing destination is a reconciliation case. See [the internal handoff contract](service-state-handoff.md).

The fixed accounts are `_milvago_community` and `_milvago_commercial`. Root
commands retain both native local record GUIDs during each invocation. The private
`prepare-macos-runtime` intention also binds both GUIDs across import, enrollment,
anchor publication and service handoff. An observed GUID change is refused even
with unchanged UID/GID. This does not prove creator ownership or the absence of
credentials. Account creation, noninteractive login configuration, UID/GID
observation and a matching group remain required. The historical
`/Library/Application Support/Milvago/run/agent` directory is not adopted or
modified. Community and Enterprise now use distinct edition-specific resources.
Existing development layouts need explicit installer reconciliation; there is no
automatic migration or takeover of another edition's files.

`installable`, `signatures_verified`, `account_os_verified` and
`installed_state_verified` are always false. Missing dependencies include signed
Agent/verifier/Review/application artifacts, real enrollment state, root-owned
anchor/runtime documents, TLS material, per-user Review layout and launch agent,
and a durable installation/update/uninstall transaction. The encrypted store and
its key are never fabricated here. An existing lease or scratch directory must be
reconciled while consumers are stopped; a plan is not permission to overwrite it.

The source-controlled verifier requires the complete canonical plan bytes. It
does not authenticate the input, observe the filesystem, or verify code signing.
Before applying anything, a separate installer must validate every dependency,
retain and recheck no-follow directory handles, reconcile prior transactions and
consumers, and publish a verified layout durably. Native launchd, account,
filesystem, signing, reboot and MDM behavior remain unqualified by portable tests.

The separate maintenance job invokes the same fixed edition executable with
`maintain-macos-tls` as Root/wheel, periodically at 60 seconds and at job load. It
declares no sockets, Mach services, WatchPaths, KeepAlive, environment injection
or resource-limit keys. Its standard streams are `/dev/null`. The plan also
describes `tls_policy_inlet`: Root-owned `0620`, service primary GID, at most
2 MiB accepted data, created only by `prepare-macos-tls-maintenance`. This mutable
inlet is not an ordinary empty lease file. A future installer must apply both
jobs under its real reserved artifact/account/layout transaction. Rendering the
plan neither installs a job nor proves native scheduling or macOS support.

The key semantics were checked against the SDK 26.5 `launchd.plist(5)` manual and
[Apple's launchd documentation](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html).


The native Root account reader now additionally requires the read-only local
OpenDirectory profile implemented in install_macos_account.rs: exact local
records, disabled authority, fixed home/shell, distinct record GUIDs and an empty
primary group member list. NSS identity is still checked separately. The
[account-observer qualification tool](../../macos-account-observer/README.md)
uses the same code without creating any account. This point-in-time observation
does not establish creator ownership, supplementary privilege membership,
credential absence or all authentication paths. The separate private runtime
intention binds the observed GUIDs across Root commands; it cannot detect every
identity change and restoration between observations. A transactional account and
directory producer, lifecycle coordinator and native qualification remain required; this plan is not permission to create a temporarily enabled account.

The actual fresh `prepare-macos-runtime` command now verifies a Root-selected
release-key manifest, observes the fixed existing account and publishes schema2
runtime requirements exclusively. Its private intention carries both record
GUIDs across subsequent Root commands. This still neither applies this layout
nor creates an account, proves creator ownership or qualifies installation.
See [the internal runtime preparation contract](runtime-preparation.md).

The separate [fresh directory command](directory-preparation.md) now creates the
four Root foundation directories with an exclusive, journaled transaction. It
does not apply this complete plan, create the account or prepare service-owned
directories and leases. Old prefixes and edition migrations remain conflicts.
