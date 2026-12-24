# Root enrollment phase

The internal `enroll-macos-root` command takes no arguments and runs only in a
macOS proxy build as root. It uses the fixed edition root, its current runtime
pins, root-private `installation/provision.json` and `installation/registration`.
The configured service account/group, observed platform UUID and hostname are
checked. During an invocation, every account guard also compares the local user
and group record GUIDs retained from the first native observation. A different
GUID with the same UID/GID refuses before further guarded work. This includes
checks after HTTP replies; a refusal preserves the already committed phase and
requires reconciliation. The runtime bootstrap binding persistently commits
both account record GUIDs, numeric IDs and the machine identity; enrollment
reloads it and refuses a changed record across invocations. This does not
establish account creation ownership or an atomic transaction against privileged
directory changes.

Hostnames follow the server's 120-byte, whitespace and Unicode-control
rules; they are neither silently truncated nor trimmed.
This new root phase requires an HTTPS origin, including for loopback addresses,
before creating a lock, key or intent. Signed policy verification happens after
the deployment token has been sent, so it cannot authenticate an HTTP listener
in advance. The historical HTTP exception in other commands is unchanged.

This phase initializes the HTTP client from the same root-owned sibling
`config` directory as the service, beside its future `state` leaf. It honors an
explicit private CA, system-store option or HTTP proxy through the existing
configuration reader. It does not install a CA or change the host's trust or
proxy settings. A configured CA that cannot be read blocks the request.

Only the bounded `/v2/install` exchange is shared with generic bootstrap. The
root phase never calls generic `stage`, `resume`, clone or reinstallation logic.
It uses a separate descriptor-based Store with nonblocking locks. The lock is
released for each HTTP request, and retained key/state/lock identities are
rechecked before and after the response and before saving. Missing keys,
redirected entries or conflicting snapshots are refused without a reset.

Before the first POST, root durably saves `root-enrollment.intent.json`, its
encryption key and the encrypted pending identity/secret. The immutable intent
freezes installation UUID, hostname, platform, version and normalized
capabilities, together with the machine/account and provisioning identity. A
lost response repeats those exact request fields, including the original
version and capabilities. The shared HTTP helper receives them explicitly.
The initial capabilities describe browser navigation, browser conversation and
local inspection contracts; they do not assert qualified macOS enforcement.

A renewed provision for the same origin, policy/update keys, deployment token,
profile, edition and platform may change its version/expiry without rewriting
the frozen request. An implicit profile/key rotation is refused. A partial
intent without its durable pending secret needs reconciliation; it never causes
another secret or installation UUID to be generated automatically.

The returned device credential is durably saved before fetching `/v4/policy`
and `/v3/detection-catalog`. Policy fallback to v3 is absent in this phase.
Signatures, freshness, revision/hash floors and the signed device recipient are
checked before success. After the final OS callback, the original key and
encrypted state bytes are checked again without another callback. An authenticated refusal is persisted, while an
existing credential skips the installation POST and never creates a pending
reinstallation. Online flags or a transport success alone cannot complete this
phase. Deployment tokens remain in the root Store; the separate service handoff
uses a positive field list and independent encryption.

Any private/public/pending installation anchor, service destination or handoff
journal freezes root enrollment mutations. This phase does not refresh an
already published installation behind a handoff stamp. A complete installer
must reconcile its phase journal and explicitly handle updates, expired partial
publication, uninstall and recovery. The command creates no anchor, loads no job
and activates no network extension or browser extension.

The native entry captures a shared BootstrapBudget before NSS, machine and
hostname observations. The context accepts that same start and deadline, with
a default ceiling of 45 seconds and support for a shorter caller ceiling. It
rejects future starts, zero/excessive limits and expired admission. It rechecks
the budget and retained context after each OS observer. The standalone command owns its lock. The initial `bootstrap-macos-installation`
coordinator passes its original 30-second budget and retains the directory and
enrollment locks across account, runtime, import and enrollment phases.

Pure leases precede creation of enrollment.lock, state.lock, state.key, the
immutable enrollment intent and the first encrypted state. Atomic replacements
also check the lease before stale-temp removal, creation, write and rename.
The existing reserved-temp error cleanup remains in force. A late error retains
the committed state for explicit reconciliation. PrivateTemp still has an
inherited implicit descriptor close, so not every close error is observed.

For the complete coordinator, the final successful enrollment seals its original
key and encrypted state under the Store lock only after all HTTP is finished.
The original intent, runtime, provision, key/state descriptors, account/machine
and original deadline transfer into Identity/Source without reloading or
reserializing credentials. A captured signed-document monotonic cap follows
this handoff into component and observation budgets, through final closes.
The standalone command consumes and closes that retained output before success.

The token exchange and document fetch build the request before checking the
remaining original budget at send. Their timeout is the minimum of eight
seconds and that remainder. The POST also checks provision expiry before send;
an accepted reply is saved under the original budget without reusing the token.
The legacy generic bootstrap helper retains its eight-second behavior. Budgets
are checked again after the enrollment context closes. The scoped campaign
passed 222 Rust executions and nine compilation graphs over 19 current profiles,
including the 30 enrollment cases per edition and actual leased state writes.

These checks do not cancel a blocked
OS account lookup, filesystem barrier or suspended process. Portable tests use
synthetic identities and an isolated loopback server with no external network.
HTTP is permitted only by the explicit test-directory fixture constructor;
installed paths remain HTTPS-only even when compiled with test support.
Separate HTTPS fixtures use the production strict-origin path, real reqwest/rustls
handshakes and a synthetic private CA in the isolated Linux namespace. An explicit
CA opt-in permits the three enrollment/document requests and anchor publication;
absent, foreign or unapproved CA trust, wrong SAN and invalid leaf dates produce
TLS attempts without HTTP credentials. Without opt-in, the CA file is ignored and
public trust remains enabled; it is not a configuration error before connection.
A lost authenticated POST response preserves the frozen pending identity. A valid
HTTPS redirect trap is reachable as a positive control, then receives no additional
connection during enrollment. This tests no-follow, not rejection of all 3xx JSON
responses. An authenticated channel still cannot authorize a modified signed
policy. Server counters are read only after the bounded worker is joined.

These fixtures qualify the actual enrollment TLS client under Linux with synthetic
PKI. They do not qualify the macOS system trust store, hardware identity,
Go/PostgreSQL transactions, APFS/Darwin persistence, service installation, signed
artifacts or power-loss recovery. Native and server integration checks remain
required before delivery; no host CA, proxy or service setting is changed.

The separate server-side release authorization and secret delivery contract is
described in [the internal server provisioning notes](server-provisioning.md).
The installer must preserve its exact package version and digest selection; the
server metadata signature does not supply Apple package or installation proof.


Fresh installer provisioning can be supplied through the separate
[Root-private provisioning importer](provision-import.md). It requires the fixed
runtime/account/private directories and an empty registration; it never creates
those prerequisites or starts enrollment. Existing enrolled state is not an
import/repair target. This component does not complete the Mac installer.

The separate [fresh application-proxy TLS importer](tls-import.md) validates and
publishes supplied per-host material after anchor publication. It does not issue
certificates, change system trust or activate a service.
