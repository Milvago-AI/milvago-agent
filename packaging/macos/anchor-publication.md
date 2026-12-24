# Root anchor publication

The macOS proxy build provides the internal command `publish-macos-anchor` with
no extra arguments. It uses fixed installed paths and accepts no state directory,
account, credential, key or hostname through arguments or environment variables.
This is one installation phase, not a complete installer or enrollment command.
The separate [`enroll-macos-root` phase](root-enrollment.md) prepares the root
registration through the installation API and fresh signed document exchanges.

Under `/Library/Application Support/Milvago/<edition>/`, it requires:

- the root-owned runtime document for the current compiled release and roles;
- root-private `installation/provision.json`;
- an existing root-private encrypted Store in `installation/registration`;
- the matching `_milvago_<edition>` account and group, with home `/var/empty` and
  shell `/usr/bin/false`;
- the real platform UUID and current signed policy/catalogue in that Store.

The command acquires the installation and Store locks without waiting, retains
the directory and file descriptors, decrypts the existing Store and checks its
relationship to the provision, account, machine and signed documents. Pending
installation, pending reinstallation, an unsettled update or an existing proxy
floor in the registration Store is refused. A root registration Store is not an
imported service Store. Cached online flags do not replace signature verification.

The first successful attempt stores the complete non-secret binding privately
as `installation/proxy-installation.json`, owned by root with mode `0600`, and
synchronizes it before publishing `anchor.json` as root `0644`. Publication uses
a complete `.anchor.pending` and an exclusive rename. Existing public bytes must
match exactly; the command never overwrites divergent state or generates another
UUID on an identical retry. The complete record, source files, locks, account and
machine are checked around publication.

A late error may leave the anchor published. Inspect and reconcile that outcome;
do not delete the private identity to retry. A complete matching pending record
can be resumed. Missing private identity with an existing public/pending anchor,
partial records, unexpected permissions, changed sources or different identities
require explicit reconciliation. Synchronization errors remain visible.

The command makes no HTTP request, loads no job, modifies no CA or proxy setting,
and transfers no Store to the service account. The separate internal
[`handoff-macos-service-state` phase](service-state-handoff.md) prepares a distinct
encrypted fresh service Store. Existing service floors, refusals and queues
require a separate update transaction and are never reset by that fresh path.

The portable tests use a disposable Linux root namespace and synthetic identities.
They cover real encrypted Store reads, exclusive publication, retries, replaced
locks/sources and injected faults at write/sync/rename phase boundaries. They do
not simulate real syscall failures or qualify Directory
Services, IOKit, APFS, `F_FULLFSYNC`, Darwin's exclusive rename, code signing or a
real root enrollment. Power-loss durability remains a native qualification item.
