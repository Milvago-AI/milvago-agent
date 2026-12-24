# Prospective release admission

Internal implementation contract for manifest admission, artifact import and
private staging. Active release selection and executable handoff remain incomplete;
this is not an operational update or installation recipe.

`prepare-macos-release-transition` takes no arguments and reads at most 16 KiB
from stdin using the existing signed runtime-release envelope. The old installed
Source and its locks are captured before input is read. The original operation
budget and policy/catalogue budget survive input waiting, native observations,
record publication and final closes. Candidate expiry adds a separate cap.

The old authenticated runtime binding selects the verification key. A different
key supplied in the candidate envelope is refused even if its self-signature is
valid. Both releases must have complete schema 2 application requirements, the
same edition, Team ID and exact architecture list. Versions are canonical and
compared numerically; the candidate must be strictly newer. The ordinary runtime
reader still requires its own compiled version and cannot load the candidate.
The old manufacturing expiry does not erase its historical verification key;
the candidate must be fresh for every admission attempt.

The transaction retains the original installed Agent file and directory through
its native identity observations, then rechecks them locally after each observer.
It writes only Root-owned mode0600 `release-transition.intent.json` and
`release-transition.admitted.json` beneath the existing installation directory.
The intent binds the original directories, runtime/state records and predecessor
release to the complete canonical candidate manifest. The receipt binds the
original intent witness and candidate commitment. Completed retries validate
that original intent witness and receipt content; both handles remain retained
through the invocation. They accept only the same candidate under the same
original source. Unpaired records, a changed intent identity, malformed proofs
or substitutions observed during the invocation are preserved and refused. An intent
without a receipt is not adopted automatically or treated as staging authority.
A late expiry or close failure can leave records present without a successful
command result; future consumers must revalidate their scope and fresh budgets.

This admission does not copy or execute candidate artifacts, change the current
runtime, stop a service, activate a Provider, consume or reset a quota, install
trust or alter enrollment. The receipt describes expected signed metadata, not
observed candidate bytes. The staging command below verifies and retains real candidate artifacts.
Later phases must select a complete release atomically, preserve the authenticated
old quota origin and perform an owned, mutually authenticated executable handoff.
The existing extension callbacks and their pending-approval/reboot states must
remain linked to that transaction.

Validation is scoped to isolated fixtures and compile checks. It is not evidence
of a native macOS update, genuine signing/notarization, a distributable Agent or
absence of every vulnerability. Apple identity, native platform qualification,
complete lifecycle recovery and the rest of the shared-proxy plan remain due.

## Prospective artifact locations

The admitted transition now projects its binary, Review and complete application
expectations from the successor manifest. It does not reuse the current runtime
binding. Both location values are derived from the canonical UUID in the original
retained admission: `installation/release-source/<UUID>` and
`installation/release-staging/<UUID>`. Edition, stage and artifact roles have a
closed Rust/C representation; caller-selected paths are not accepted.

Distinct native readers verify Agent/verifier files, the five-file Review tree
and the complete 53-file application tree at these private locations. Review and
application readers retain their original descriptors; the binary reader is a
point-in-time observation, so its future coordinator must retain and recheck its
own file descriptors before and after the observation. Signatures, hashes,
architecture, Team, pins, metadata and complete tree checks remain required.
Existing initial and installed readers keep their original paths and checks.

These readers and projections grant no independent permission to copy or execute.
The Root staging command connects them to the private store and its receipt.
Active selection and executable authority remain separate. The source/staging
readers are compiled and fixture-tested; positive Apple signature behavior at
those locations still requires native qualification.

## Private copy helper

The internal release-store helper now retains a closed tree of 60 files and
90 nodes. Its layout is bound to the admitted UUID and the distinct source and
staging namespaces. It validates original objects, ownership, private modes,
complete directory inventory, file sizes and hashes. Copies create new entries
exclusively and keep their descriptors; existing or interrupted destinations are
preserved and refused. Its witness binds the namespace identity, every retained
node and the expected file parts. A pure lease is checked immediately before
writes and each synchronization, including after a potentially slow source read.

The Root command obtains resource measurements from the existing native readers,
retains both input and output observations, and binds the complete result to a
durable staging receipt. Filesystem fixtures do not establish native signature
authority, activation, quota continuity or a complete update. Blocking filesystem calls may
finish after a deadline; the coordinator must still refuse a late acknowledgement
and preserve the original caps through all final closes.

## Root staging transaction

`stage-macos-release-transition` takes no arguments or stdin. It requires the
complete admitted manifest, its imported receipt and matching Root-owned tree at
`installation/release-source/<UUID>`. The UUID comes only from the retained
admission. The import command below produces this tree; staging does not download
or import an arbitrary path.

The existing owned Root supervisor invokes the command. Real and effective UID
must both be zero. The old Source, locks, installed Agent and original operation,
policy and candidate budgets remain in force through final closes. Both admission
journals are checked and synchronized before staging effects. All four release
journals normalize their group to zero after exclusive creation, including when
the Root caller has a different effective group.

The native input readers supply the complete 60-file parts. The copy helper
checks the closed 90-node tree and retains original descriptors. Inherited file
size limits are checked before the destination exists. The copy creates only
private files and directories under `installation/release-staging/<UUID>`; it
never overwrites an existing tree or changes the initial intake, active `bin`,
runtime, quotas, enrollment or `/Applications`.

Independent output native readers repeat signature, Team, architecture, pins,
metadata and resource-seal checks against the admitted successor. Input and
output handles and tree objects remain retained around observations. After the
last external observer, exact object checks precede the acknowledgement path;
no external observer is invoked after artifact handles close.

The import, staging and executable receipts share a schema. Format 2 binds
the APFS volume UUID and inode of the namespace, each node’s inode and protected
metadata, and the original content measurements. A device number is checked
while holding the tree open. macOS can assign a different number after a reboot.
The installed agent writes format 2 for its own enrolled runtime. A package
preparing a transition on behalf of another enrolled version writes format 1
for compatibility. Retries use the format of the authenticated import receipt.
Format 1 requires its original device-dependent measurements.

The Root-private `release-transition.staged.json` contains the schema, the original
operation UUID, admission and imported-receipt witnesses, input and staged tree
witnesses and a digest of the parts. The imported receipt remains retained and
is rechecked after external observations. Receipts and both admission journals
are synchronized before success. Complete retry reopens the same trees, verifies their original witnesses
and native observations and reestablishes receipt durability without copying.
A missing, malformed or changed proof is refused. An unreceipted destination is
preserved; it is not silently adopted or overwritten. A late error may leave a
complete receipt, which a later explicit retry must fully validate again.

This command does not select or launch the successor. Genuine artifact manufacture
and packaging, executable generation, atomic active selection, old quota-context
continuity and the owned executable handoff remain separate work. Linux fixtures substitute
native observations; Mac compile checks do not qualify Apple signing, APFS crash
behavior, real installation or the full operating-system matrix.

## Root artifact import

`import-macos-release-artifacts` takes no arguments. Nonterminal stdin carries
one binary packet: `MLVRLS02`, the original admission UUID, a big-endian file
count of60, four zero reserved bytes, then60 pairs of big-endian u64 length and
32-byte SHA256. The fixed header is2432 bytes; file bodies follow in the closed
layout order, with exact EOF required. No packet field supplies a pathname.

The original Source, admission, installed Agent and policy/operation/candidate
budgets are retained before reading. Sizes, signed executable measurements,
the complete layout and inherited file limit are checked before tree creation.
Reads and writes use at most64KiB chunks. Every file is at most128MiB; the full
layout adds its existing per-role, application and resource bounds.

Import creates only exclusive Root0:GID0 private entries under the fixed source
UUID. It retains their descriptors, checks full bytes and directory inventories,
and synchronizes the result. Independent native readers then verify the complete
Agent/verifier/Review/application/Safari/Provider set before the canonical
`release-transition.imported.json` receipt is created. Transport hashes alone
never authorize staging, installation or execution.

A complete retry retains and resynchronizes the original receipt and tree,
revalidates native observations, and consumes and verifies the entire new packet,
including EOF. It never overwrites the tree. An interrupted source without its
receipt remains preserved and refused. Late failures may leave completed files
or a receipt and do not prove rollback. Current runtime, quota and services are
unchanged by this command.

`scripts/pack-macos-release.py`, run with isolated Python (`-I`), emits this packet
from a private candidate tree for an explicit edition and admission UUID. It
checks the closed inventory, file bytes and retained directory-name bindings.
It is a candidate transport tool, not a signer or a trusted source factory. This
successor import also does not replace the separate first-install delivery path.

## Original quota preparation

`prepare-macos-release-handoff` takes no arguments or stdin and uses the same
owned Root supervisor, original clocks, manifest admission, native artifact
readers and complete staging verification. It can finish the existing staging
step before preparing the quota origin. It never selects or launches a release.

The command reopens the actual installed coordinator publication, including a
selected generation's original ancestry, and retains its original quota intent,
initialization and marker. The current encrypted ledger must authenticate under
the old retained Source and match that initialization. Missing, altered or
pending quota data is preserved and refused; no quota initialization or recovery
is performed here. Original anchor, publication, quota and current-ledger files
are resynchronized before acknowledgement. All handles stay held through the
last account/native observations and the final artifact-byte checks.

The exclusive Root0:GID0/0600 `release-transition.handoff.json` is bounded to
16KiB. It binds the original admission/staged receipt, public enrollment, old
quota context, coordinator publication and immutable quota-origin descriptor.
No credential, Root key or current ledger is exported. The current ledger can
continue advancing between invocations: an exact retry validates the latest
authenticated ledger without resetting it or changing the original handoff
receipt. Conflicts are not overwritten. A late failure can leave a receipt and
requires full revalidation on retry.

This is preparation for the later owned executable handoff, not an independent
historical Source, an active selector, a quota-consumption permit or proof of
quiescence. The successor must still authenticate the original installation,
retain the original quota origin and latest ledger, and complete the mutually
authenticated old/new handoff before activation. Atomic selection, native
process/account/Apple qualification and the complete update remain unfinished.

## Private executable generation

`prepare-macos-release-executable` takes no arguments or stdin. It uses the same
retained Source, owned Root supervisor, complete import/staging verification and
original-quota preparation. The existing operation, policy and candidate clocks
remain in force through every final close; tighter inherited limits are refused.

Only the staged Agent is copied into the fixed
`installation/release-executable/<admitted UUID>` namespace. All directories are
Root0:GID0 mode0700. The copy is created exclusively as mode0600, fully hashed,
closed for writing and changed to mode0500. Input and output descriptors and the
complete original stage remain retained. This namespace accepts only the Agent;
verifier, Review, application and caller-selected paths are refused. The native
reader independently checks the copied binary's signature, Team, architecture,
source, version, pins, bytes and exact protected location.

The Root0:GID0/0600 `release-transition.executable.json` is bounded to4096 bytes
and binds the original admission, staged receipt, immutable quota-handoff proof
and executable tree witness. It contains no key, credential or current quota
ledger. Exact retries retain the same file and proof, repeat native observations
and restore their durability. Changed proofs, unsafe objects, extra entries and
unreceipted or interrupted generations are preserved and refused.

Preparation registers the update supervisor with launchd before publishing
the first executable receipt. It leaves the active runtime unchanged. If a
campaign notice is present and the selected request still matches the admitted
one, periodic maintenance checks the supervisor registration. A confirmed
absence schedules preparation alone. An ambiguous observation stops the
attempt. Maintenance skips scheduling during activation, execution and
finalization, including pending writes for these phases.

An executable retry requires the original staged and quota handoff receipts.
The worker revalidates the signed artifacts and the private executable before
restoring the registration. The system authorization check still applies.
A file or receipt left after an interruption grants no independent authority
to launch the successor. The complete exchange and recovery still require
native macOS qualification.

The native observer reuses Apple's
[Code Signing Services](https://developer.apple.com/documentation/security/code-signing-services/).
Isolated filesystem tests and cross-compilation do not establish positive Apple
signature behavior, Gatekeeper/notarization acceptance, native process identity,
APFS interruption recovery or absence of all vulnerabilities.

## Read-only successor exchange

`exchange-macos-release-successor` takes no arguments or stdin. It requires the
existing complete admission, imported/staged trees, quota preparation and private
executable proof. Missing or interrupted preparation is refused. It launches only
the pinned Root-only successor at the fixed executable location, with its one
closed worker argument, cleared environment with a fixed allowlist and original caller limits.

The private protocol uses exactly Request, Response, Finish and Closed, each bounded to
8KiB and canonical JSON. The nonce and all observed admission, stage, executable,
old-context and current-ledger witnesses must match. Both processes retain kernel
task-name rights and validate the full audit-token code guest. The parent owns
the unreaped child PID; the receiver observes only its actual parent and itself.
An inherited socket, UID, supplied PID or parsed frame is not peer authority.

Only the original enrollment and state lock descriptions are duplicated to the
fixed child descriptors3/4, beside its private protocol socket on descriptor0.
No credential or state key is transferred. The receiver claims those descriptors
before opening files, sets close-on-exec, checks their protected names and shares
the existing exclusive locks. The two roles are read-only; shared descriptions
preserve exclusion against other writers, not serialization between delegates.

An older runtime can be loaded only as the predecessor of a strictly newer,
exactly compiled, fresh successor signed by the same installed key and matching
edition, Team and architecture. Ordinary runtime readers retain their exact
compiled-version checks. Old policy snapshots use that verified predecessor's
version; live mutation and ordinary policy export keep the current version.

The successor retains its complete verified Source and current quota through its
Response and waits for Finish. The parent revalidates the live process before
Finish. The successor sends Closed only after validating Finish and successfully
closing its retained artifacts, Source and peer observations. Closed, final EOF,
successful owned-child exit, original-source checks and all
original budgets are required for success. No journal records a reusable process
permit. The receiver performs no active selection, quota consumption, enrollment,
trust or service change. Actual release cutover must remain inside its owned,
authenticated transaction; this read-only result cannot authorize a later launch.

Native process/audit-token behavior, descriptor transfer, signature validation,
performance and complete update/recovery remain subject to macOS qualification.
