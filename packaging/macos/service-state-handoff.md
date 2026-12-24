# Fresh service Store handoff

The internal `handoff-macos-service-state` command takes no arguments. It requires
the same fixed root registration, current runtime, OS account and machine checks
as `publish-macos-anchor`, plus identical private and published anchors. It makes
no network request and does not load launchd, install certificates or change a
proxy setting. It is one phase of the future installer.

The service State is built from an explicit field list: enrollment identity and
credential, policy/update trust keys, authorization generation, policy revision
floor, the verified signed application policy and detection catalogue with their
revisions/hash, and the observed machine fingerprint. It carries no deployment
token, root provisioning, pending secret, queue/history, online flag or cached
synchronization time. Its encryption key and nonce are freshly generated; the
root Store remains independent and unchanged. This path accepts only a fresh
service destination. Existing service state, including an empty directory, is
never reset or taken over.

Root-private `service-state.intent.json`, `service-state.prepared.json`,
`service-state.delegating.json` and `service-state.complete.json` remain under
`installation`. The intent commits to the exact encrypted preparation before
staging starts. The prepared record binds the directory and all three file
inodes before ownership changes. Records are immutable, canonical and flushed.

The fixed `.state.pending` directory is created next to `state`, initially root
`0700`, with three root `0600` files: `state.key`, `state.bin` and an empty
`state.lock`. Their complete preparation is flushed before the prepared record.
Before delegation, a partial transfer can reclaim only the recorded leaf inodes
inside that still root-private directory, verify their bytes and resume. A
missing or partial preparation requires reconciliation; it never creates another
key to replace the committed one.

The durable delegating record is written after leaf transfer and writer closure,
before the last `fchown` of the directory. From that marker onward, recovery uses
only the prepared inodes and metadata, even if the directory is still root-owned.
The directory ownership change is irreversible delegation to the service UID.
The service can then access its intended data through the pending name. Root
does not read or parse that directory after delegation, reclaim it, delete it or
reconstruct it on failure. Retained descriptors are closed before an exclusive
same-parent rename publishes `state`. The root parent protects both names.

After an ambiguous rename, the same published directory can be reconciled by
its recorded identity. Completion records publication of that inode; it does
not certify its current content, which the service can already modify. The
service's own protected Store and signed-document readers remain responsible for
its current authority. A changed source, journal, account, directory or competing
destination stays closed and needs explicit reconciliation.

Portable qualification must use synthetic data and an isolated root namespace
with only `CAP_CHOWN`, no network, no writable source/toolchain mounts and bounded
scratch. This exercises actual Linux ownership and rename behavior, not macOS
Directory Services, APFS, Darwin ACLs/rename/full flush, real service-UID operation,
power loss or signed installation. The complete installer, update and uninstall
transaction and native qualification remain required.
