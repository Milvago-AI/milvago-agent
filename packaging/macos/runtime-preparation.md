# Fresh runtime requirements preparation

`prepare-macos-runtime` is an internal, fresh-only Root command in the opt-in
Mac proxy build, including the real Enterprise Bridge. It takes no path argument,
never creates an account or directory, and never enrolls or activates a service.
It requires the protected public installation directory and its private
`installation` and empty `installation/registration` directories to exist.
The separate [fresh directory producer](directory-preparation.md) supplies this
foundation without creating an account, runtime or service. The separate
supervised `prepare-macos-service-account` operation now provides a journaled
Root-only local disabled-account creator before runtime publication, described
in the [Root command contract](root-commands.md). Its OD/NSS behavior remains
natively unqualified. These commands are not a supported macOS installation
procedure or a qualified installer.

The command reads a nonterminal stdin object, bounded to16KiB and30seconds:
`schema:1`, `release_public_key`, and `release_manifest`. The latter has exactly
`payload` and `signature`, in canonical standard base64. No signing private key,
boolean verification claim, service UID, path or identity override is accepted.
The administrator must select the release public key through an independent
trusted deployment channel. A key delivered with a manifest does not authenticate
Milvago independently. The command treats the supplied key as an explicit Root
bootstrap choice; it never learns it from the service Store or policy data.

The following describes the retained v1 signed-release form. The separate
composite-application v2 release uses its own signing domain and is described
in the [runtime release factory contract](runtime-release-factory.md). Neither
release version is the private bootstrap-journal version described below.
For v1, the Ed25519 signature is verified strictly over
`milvago.macos-runtime-release.v1\0` followed by the exact payload. The payload
is at most8KiB, canonical compact UTF-8 JSON with lexically ordered keys:

- `schema:1`, `kind:"macos-runtime-release"`, `platform:"macos"`, the compiled
  `edition` and `release`, `team_id`, `source_sha256`, and `expires_at`;
- the declared `architectures`, one or both standard ARM/Intel targets, in
  ARM-then-Intel order;
- `agent` and `helpers` containing exactly `flow`, `review`, and `verifier`.
  Each role has `bytes` (33..128MiB), `sha256` and `cdhashes` (one to four
  strictly sorted unique hashes).

Team identifiers contain ten uppercase ASCII letters/digits. SHA256 and
CodeDirectory hashes are nonzero lowercase hexadecimal. Expiry is UTC RFC3339
with whole seconds and `Z`. Field order is canonical recursively; role objects
use bytes/cdhashes/sha256, helper objects use flow/review/verifier. Unknown,
duplicate, null, wrongly typed, noncanonical or oversized data is refused.

The command resolves only `_milvago_<edition>` by its fixed NSS name, then
reuses the existing UID-based NSS/OpenDirectory verifier. It retains UID/GID,
both native record GUIDs and the platform UUID. This is an observed account
profile, not proof of creator ownership, absence of credentials or atomic safe
account creation. The runtime also captures the separate creator's private
intent and completion when either fixed name exists. Both must be canonical,
Root-owned/GID0/mode0600, and describe the observed UID/GID, both GUIDs, machine
and edition. A partial, orphaned or altered creation journal is refused. The
actual NSS/OD profile remains independently required. Global numeric-ID
reservation, all authentication paths and native creation remain separate
qualification requirements.

Under the enrollment lock, Root commits `installation/runtime-bootstrap.json`
as a private0600 record before publishing the exact existing schema2
`runtime.json` projection. The intention retains the selected key and signed
manifest, account identity, machine and runtime hash. With creation evidence,
private bootstrap schema 2 additionally binds the original witnesses of both
creation files. Both descriptors remain retained and are rechecked after
observers. Their original records are resynchronized under the same guards
before creating the runtime intention. The complete matching witness chain is
required by every later private Binding, including import and enrollment.
Schema 1 remains byte-compatible only while both creation names are absent;
absence is rechecked around observers. Missing evidence never downgrades a
schema 2 binding or authorizes reconstruction of its witnesses. Public
`runtime.json` stays at its existing schema 2 and its bytes are unchanged.
Publication stages
`.runtime.pending`, synchronizes, then uses an exclusive rename to a public0644
final. Different, partial, linked or insecure entries are never repaired,
removed or overwritten. Only an identical complete retry may reconcile.

First-publication versus final-reconciliation mode is fixed at admission. A new
publication must stay fresh through its final guard, including after rename.
The admission UTC expiry is also converted into a monotonic deadline, capped at
30seconds; a wall-clock rollback cannot extend it. The operation's original
30-second budget starts before stdin and NSS/machine observations and is passed
into context admission. The release-expiry UTC/monotonic mapping retains its
own admission pair; neither budget is rearmed by loading the context. Private
intent and public staging creation receive the original pure lease, with a
fresh check immediately before exclusive rename. A lookup or callback that
returns after expiry cannot start those following creation operations. Both
time limits are checked again after all context descriptors close, before
reporting success.
A late error can leave an exactly committed final; it is not evidence of rollback.
Only an identical final already admitted with its private intention may reconcile
after expiry. Losing the private intention never authorizes reconstruction from
the public runtime. Losing a final during reconciliation refuses recreation.

Import, enrollment, anchor publication and service-state handoff retain and
recheck this binding. Recreated account records whose GUID changes are refused
across commands even with unchanged UID/GID, as are changed machine/runtime/key inputs. Provisioning
must use the same release key as the private intention and a distinct policy key.
No old public-runtime-only fallback is supported by these fresh commands.

The current scoped campaign passed 254 Rust executions and nine compilation
graphs over 17 current profiles. Fifty runtime cases per edition include twelve
new producer/journal and deadline cases. They run the real account-journal
producer into runtime publication with a named directory stand-in, check both
retained witnesses and sync barriers, and refuse downgrade, replacements and
late journal changes. The staging-expiry case expires the pure lease; it does
not simulate native filesystem latency. Creator12, import25 and preparation40
regressions pass per edition. Six Mac ARM/Intel entry graphs include Safari
with SDK26.5/minimum15, plus Windows and the actual Enterprise Bridge on Linux.
One E0308 preliminary compile, with no executed tests, is excluded. These are
source and bounded Linux observations, with no native OD/APFS, genuine Agent
manufacture, complete installer or signing qualification. Scoped clean reviews
do not guarantee every vulnerability is absent.

The manifest authenticates expected requirements under the Root-selected key.
The retained Binding now keeps the verified release for the separate
[installed Agent/Verifier preflight](installed-binaries.md), including expected
file lengths, SHA-256, architectures, declared source, Team, roles and CDHashes.
Those expectations are never learned from the inspected files. A historical
release expiry does not become a new request deadline or erase its provenance;
the actual preparation still requires current authenticated policy and its
original signed operation budget.

Its artifact hashes, sizes, architecture declarations and CDHashes do not prove
installed executable placement, Apple signing, source/compiler/signer provenance,
notarization or running-process identity. Existing dynamic peer verification and
policy budgets remain required. Genuine release reservation, factory custody,
native account/directory qualification, lifecycle coordination, TLS material, update,
uninstall, MDM and native OS qualification remain separate work.

The caller must supervise the command in the bounded offline native verification
environment. Deadline checks between calls do not cancel every NSS, OpenDirectory,
IOKit or filesystem operation. Linux fixtures exercise real cryptography and
exclusive filesystem publication with synthetic identities; they do not qualify
Darwin, APFS, power-failure durability or an installable agent.
