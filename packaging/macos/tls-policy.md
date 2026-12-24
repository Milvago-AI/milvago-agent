# Current signed TLS policy (internal)

The Root enrollment archive and current policy have separate lifetimes. Root
registration state/key, runtime and provisioning records remain unchanged after
enrollment. Issuer and importer source stamps continue to bind those original
bytes. A Root-owned 0600 `installation/tls-policy.json` supplies fresh signed
policy and catalogue documents without rewriting credentials or CA custody.
This is an implementation contract, not a macOS installation recipe.

The service refresh path now also copies this request through the separately
prepared [maintenance inlet](tls-maintenance.md), after dropping Store/Owner
locks. The Root maintenance entry uses the same verifier and anti-rollback
rules, then renews while retaining the same Root identity, descriptors, locks and
original clock. It loads the new current-policy snapshot without reloading the
immutable identity or rearming its budget. Node and completion records witness
the data transport only; signatures and current recipient/expiry/floors remain
independently required. Native scheduling and complete installer delivery are
still unqualified.

`export-macos-tls-policy` takes no arguments and loads the real installed service
source through its existing identity and shared-lock checks. It emits only the
signed policy/catalogue envelopes and their edition, compiled release and actual
installation binding. No raw registration state, credential, state key, queue or
private TLS key is emitted. This export grants no Root operation or flow permit.
The containing installer still needs a bounded service-to-Root transfer and
scheduling mechanism; neither networking nor automatic acquisition is added here.

The supervised Root command `refresh-macos-tls-policy` takes no arguments and
accepts at most 2 MiB through stdin. It requires canonical closed JSON, schema1,
the compiled edition/release and the actual enrolled installation digest. Root
validates both signatures under the immutable enrolled server key, the policy's
device recipient, current dates, supported versions and engine requirements.
The existing verifiers limit policy lifetime to 15 minutes and catalogue lifetime
to seven days. Root account IDs/GUIDs, machine, runtime, registration records,
matching retained anchors and absence of pending anchor publication are checked
throughout the operation, including after account/machine observations.

`Identity` describes the protected enrollment archive. `Source` adds current
signed documents and exposes only a positive state projection: existing server,
keys, device, credential and authorization generation, plus validated policy and
catalogue. Root seed, issuer, importer, profile and upstream consumers use this
current state. Missing snapshots require the original documents to be fresh;
an expired or invalid current snapshot never falls back to the original policy.
An expired snapshot may be replaced by a separately verified fresh request.

Original and retained snapshots provide antirollback floors for revisions,
issue dates and semantic content. Equal revisions cannot change semantic content;
equal revision/issue dates cannot shorten expiry. Historical signature/date
verification derives these comparison floors only. It cannot construct live
VerifiedInputs, admission, trust, certificates or an execution capability. All
live inputs are verified against the current clock. UTC and monotonic budgets
expire at the earlier signed expiry or 30 seconds, including after final closes.

The canonical snapshot binds the original Root source and actual accounts,
machine and anchors. Writers hold the existing nonblocking enrollment lock.
Publication stages a protected single-link 0600 `.tls-policy.pending`, checks the
retained current inode, then renames inside the same Root-private directory.
Initial publication is exclusive; an authenticated update replaces only its
checked current policy file. The record and parent are synchronized. This relies
on the Root-private namespace and cooperative lock; it does not exclude another
authorized Root actor or provide a multi-file transaction against such an actor.

Exact-current replay preserves the inode and repeats file/parent synchronization
before acknowledging success. An exact pending snapshot can resume only from an
independently verified, still-fresh request. The update path preserves and refuses
partial, foreign or different pending data. Exact-current replay returns before
reading pending data and leaves it untouched. This explicit data-update protocol does not
reset other journals, adopt foreign state, replay key generation, change archived
source stamps or implement generic installer recovery.

Tests exercise real signed documents, filesystem publication, faults at each
stage, a synchronization error on the exact retained inode, rollback/forks,
malformed/image/oversize input, anchor/account/source drift and signed expiry
during observation. A separate issuer/import/profile test refreshes policy after
the original expires and verifies that the original registration and CA key stay
unchanged. These fixtures use synthetic identities in a bounded offline Linux
sandbox; they do not qualify native OpenDirectory, APFS or service delivery.

Apple documents [same-filesystem rename](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/rename.2.html)
and the limits of [fsync and drive buffering](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fsync.2.html).
The implemented synchronization is not a qualified power-loss guarantee or an
assertion that F_FULLFSYNC/native storage behavior was tested. Managed same-CA
replacement, bounded retention and expired-leaf recovery have scoped portable
validation. Actual automatic job delivery/native scheduling, CA rotation,
revocation, cross-release migration, trust deployment and the full installer
remain due.
Public macOS/Safari availability remains unchanged.

## Retirement admission

A successful native entry precheck is not a lease across lock acquisition.
The actual refresh consumer requires an active installation while retaining its
original Identity, enrollment/state locks and budget. It repeats that check
before and after the account/machine observer and at the end of the publication
guard. Any public retirement marker or private retirement progress refuses
both first publication and replacement, including an otherwise exact replay.
Partial or malformed retirement is never interpreted as active. The historical
Identity reader remains available only to its existing retirement and discovery
withdrawal consumers; this guard supplies no new cleanup or activation authority.
