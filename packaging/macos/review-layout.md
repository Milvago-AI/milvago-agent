# Per-user Review resources

This is an internal implementation contract. Native confirmation remains disabled
until its complete signed delivery and native qualification pass.

`prepare-macos-review-layout` is a supervised Root operation in both endpoints and
the actual Enterprise Bridge. It accepts no arguments. Standard input contains
only canonical schema1 JSON with a positive 31-bit `uid`, at most128 bytes. The
service UID, Root, unknown fields, duplicates, wrong types and noncanonical framing
are rejected. A UID is installer selection data, never permission to impersonate
that user or approve a request. No caller-supplied path, bundle, account name,
password, request text or approval choice is accepted.

The account must already exist. A read-only observer compares NSS UID/GID/name
with typed OpenDirectory authentication-node queries by UID, name and GUID. Each
query has a two-result cap, refuses partial results and requires exactly one
matching record. Only record name, UID, primary GID, GUID and directory authority
are requested. Required scalar values and bounded aliases are validated; UTF-8
conversion refuses embedded NULs and truncated values. GUID case and alias order
do not change the observed identity. Missing/ambiguous records and identity drift
are refused. This is an observed identity, not login authorization or proof of
account-creator ownership.

The fixed destination is
`/Library/Application Support/Milvago/<edition>/review-<uid>`. The former nested
development path is not adopted or migrated. Each UID's directory is published
as one subtree without claiming a shared parent.

| Resource | Owner/group | Mode |
| --- | --- | --- |
| Per-UID root and sixteen `slot-N` parents | Root/wheel | 0755 |
| Each slot's `scratch` | Observed user UID/GID | 0700 |
| `launcher.lock`, `ui.lock`, sixteen `review.lock` leaves | Observed user UID/GID | 0600 |
| Public `layout.json` | Root/wheel | 0644 |
| `installation/review-<uid>` and private records | Root/wheel | 0700 directory, 0600 records |

There are51 managed nodes:33 directories and18 empty single-link regular leases,
plus the public receipt. It binds runtime pins and an account identity digest,
without publishing the raw account name or GUID. Root parents prevent a user
from replacing a lease to create another launcher generation. Scratch contents
remain mutable user data and are not presumed empty after delegation.

The shared publisher has exactly two compiled layouts, Service and Review.
Review's private intent/prepared/delegated/complete records live in its own
Root0700 journal. A journal directory without an intention is preserved and
refused. The Root0700 staging parent hides all resources until the exact node
map, ownership transfers, synchronization barriers and receipt are ready. A single
exclusive rename publishes the per-UID directory. Unknown destinations, stages,
partial authoritative records, wrong metadata, links and replaced nodes are not
adopted, overwritten or recursively removed.

The durable delegated witness follows all ownership-transfer and parent barriers.
A transfer observed without it is ambiguous under CHOWN alone and remains
refused. Recovery reuses the same prepared nodes. The public parent's barrier is
repeated even if a previous stage removal succeeded before its flush failed.
Root retains enrollment, both service-account GUIDs, machine, runtime, locks and
the original monotone deadline. The selected identity is checked at every guard.
The command counts stdin-read time in that deadline and rechecks its signed
budget after closing the source before acknowledgement.

Both actual consumers now use this namespace and verify its receipt, runtime
pins, current UID/GID, native user identity, ACLs, node identities, exact modes
and empty leases. The resident launcher repeats these checks before launch.
ReviewSession initializes its subprocess policy before NSS/OpenDirectory, which
may start framework threads, and keeps its original request deadline. Signature,
kernel credential, transport, UI and scratch leases remain necessary. A resource
receipt grants no execution or approval rights. This command creates no account,
app or job, enables no native inspection and routes no browser traffic through
the application proxy.

Scoped validation:512 Rust,70 Python service-plan cases,13 actual-entry compile
graphs. Per edition:31 Root layout cases,66 TLS renewal/policy/archive,43 TLS
issuer/import/profile,114 ordinary cases, one real-service parent and one
real-user parent. The latter uses UID2000 and UID2002 with the same GID2001,
empty supplementary groups, zero effective/permitted/inheritable/ambient
capabilities, no-new-privileges and seccomp. It checks private cross-user access,
lease exclusion, immutable Root metadata, changed identity, and data retained
through a Root retry. These are offline Linux fixtures. Root filesystem profiles
have CHOWN alone; credential-switching parents additionally have SETUID/SETGID.
Compile checks cover ARM/Intel actual Review and Agent/Bridge entries with
SDK26.5/min15, plus Windows and Linux. No genuine Agent or native run follows.

An earlier combined140-case process was killed after138 successes. No assertion
failure or decisive resource attribution was captured; it is excluded from final
counts. Splitting the same140 cases into31/66/43 retained the original ceilings.
Final Root telemetry requires actual before/after cgroup counters; unavailable
does not mean zero. RUSAGE covers compilation and tests together. Older and
interrupted receipts remain separate and are never relabeled as final success.

Native NSS/OpenDirectory response shapes, search policy, cached/mobile/domain
accounts, identity changes, Aqua login/logout/switching, ACL/flock/APFS/power loss,
launchd loading and signed delivery remain unqualified. Synchronous native or
filesystem calls may exceed prechecks. Root supervision does not prove cancellation
of an uninterruptible call; a helper's deadline does not itself cancel a blocked
directory lookup. UID recycling cannot revoke descriptors or undo numeric file
ownership. Mutable data may deny availability or consume space; no disk quota or
secure-erasure guarantee is provided. Full install/update/uninstall/MDM, genuine
signing/notarization and the native hardware/OS matrix remain required. Scoped
clean passes do not guarantee the absence of every vulnerability.

Apple documents the [authentication lookup node](https://developer.apple.com/documentation/opendirectory/kodnodetypeauthentication),
[bounded query parameters](https://developer.apple.com/documentation/opendirectory/odquerycreatewithnode(_:_:_:_:_:_:_:_:_:))
and [explicit attribute retrieval](https://developer.apple.com/documentation/opendirectory/odrecordcopydetails(_:_:_:)).
The [NSS manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/endpwent.3.html)
describes caller-provided storage for reentrant lookups. These interface references
do not replace qualification of the actual OS and directory setup.
