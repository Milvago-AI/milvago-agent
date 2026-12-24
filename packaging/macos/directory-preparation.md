# Fresh Root directory preparation

`prepare-macos-directories` is an internal zero-argument command in the opt-in
macOS proxy Agent and real Enterprise Bridge. It creates the fixed foundation
required by `prepare-macos-runtime`. It is not a supported installation procedure
or the complete service-plan applier.

The command requires real/effective UID0 and a protected existing
`/Library/Application Support` directory with mode0755. Its existing protected
group is preserved, including the native root:admin layout. The command accepts no
caller path, UID, release, ownership override or JSON input. The compiled edition
and native platform UUID fix its context. Other platforms/builds refuse the
command before processing a generic home argument.

Exactly four root/group0 directories are created: `Milvago` and its edition child
with0755, then `installation` and `installation/registration` with0700. There is
no account, service state, key, runtime, executable, socket, trust or launchd
creation. No existing object is chowned, repaired, removed or overwritten. Newly
and exclusively created directories, journals and the first lock have their group
completed to0 through their held descriptors. An existing lock must already have
the exact required group and protections; it is never normalized on retry.

The verified parent retains a nonblocking exclusive root0600 lock and three
immutable root0600 records with the fixed `.milvago-directories` prefix:
`.intent.json`, `.prepared.json` and `.complete.json`. Intent is durable before
directory creation and binds the edition, machine and a random transaction UUID.
The stage is the fixed `.milvago-directories.pending` sibling. Each directory is
created exclusively, opened without following links and checked against its held
descriptor. Only a newly created directory may have its mode completed; the
process umask is never changed.

Before publication, the stage has a closed four-directory inventory. Its four
distinct device/inode identities and the intent digest are committed in the
prepared record. Retained descriptors, protected paths, ownership, group, modes
and native ACL checks remain active. Synchronization proceeds from children to
parents and includes the records again on retry. An exclusive same-parent rename
publishes the whole `Milvago` prefix; destination conflicts and unsupported
filesystem operations remain errors. Final names and held identities are checked
again before a durable completion record is written.

An existing prefix without matching own records is a conflict even when empty
and root-owned. A stage without a prepared identity record cannot be adopted by
its shape alone. Prepared stage/final identities may reconcile only when exact;
lost prepared stages or completed finals are never recreated. Invalid, torn,
linked, insecure or mismatched journals require explicit reconciliation. A late
error can leave a committed final; it does not imply rollback. No fresh nonce or
automatic cleanup hides an uncertain result.

Before completion, the final must still have the closed empty layout. After
completion, an identical retry checks the retained directory identities and
protections while preserving later runtime/enrollment files. It does not verify
or authorize those files, and a zero exit status is not an enrollment or service
health receipt. Callers must finish directory preparation before invoking the
later Root commands or starting consumers.

The smallest fresh path refuses an old installation or a different edition's
transaction. Shared-prefix adoption, edition migration, the remaining service
directories and leases, per-user Review layout, account creation, release/source
custody, actual installation, update, uninstall and MDM are separate work.

A fixed30second monotonic budget is checked around observations and before
publication, and again after all retained context descriptors close. The caller
still needs an external process supervisor: checks cannot cancel every IOKit or
filesystem operation. Linux Root/caps0 fixtures exercise actual creation,
cryptography/runtime integration and exclusive rename with synthetic machine and
account identities. They do not qualify Darwin, APFS, ACLs, power-failure
durability or an installable agent.

The filesystem semantics were checked against the pinned SDK26.5
`mkdir(2)`/`rename(2)` manuals. `mkdirat` is affected by umask and inherits the
parent group; `RENAME_EXCL` refuses an existing destination. Unsupported media or
durability barriers have no weaker fallback.
