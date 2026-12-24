# Installed service resources

This is an internal implementation contract. It does not declare macOS support
or provide a complete installation recipe.

`prepare-macos-service-layout` is a supervised, no-argument, no-stdin Root
operation in both endpoints and the actual Enterprise Bridge. It retains the
enrolled Source, runtime pins, both native account record GUIDs, machine identity,
source locks and original 30-second budget through acknowledgement. The existing
signed-policy budget is also checked after closing the source. The command does
not create accounts, install binaries, deliver jobs, change trust or activate a
network extension. It can prepare resources without issuing TLS material.

The fixed destination is `/Library/Application Support/Milvago/<edition>/service`.
There are 53 managed nodes: 36 directories and 17 empty regular lease files. A
separate public `layout.json` describes their data consistency.

| Resource under `service` | Owner/group | Mode |
| --- | --- | --- |
| The `service` root, `flow-service`, and its 16 `slot-N` directories | Root/wheel | 0755 |
| `agent` and `run` | Observed service UID/GID | 0755 |
| Each slot's `scratch` | Observed service UID/GID | 0700 |
| Each slot's `service.lock` and `run/review.lock` | Observed service UID/GID | 0600 |
| `layout.json` | Root/wheel | 0644 |

The browser IPC consumer and launchd socket plan use `service/agent`. The private
review endpoint uses `service/run`; the actual flow verifier uses the 16 protected
slots under `service/flow-service`. The historical shared `Milvago/run/agent` and
older edition-level paths are neither adopted nor removed. This avoids assigning
one edition's IPC parent to the other's account. An installer must reconcile old
layouts and quiesce consumers before job replacement. Browser detection remains
independent of application-proxy activation.

The Root0700 `.service-layout.pending` parent hides an entire initially Root-owned
tree. The private Root0600 intention binds source, runtime digest, release, edition
and UID/GID. A prepared record binds its exact stage and all 53 actual filesystem
nodes before delegation. Each ownership transfer is followed by synchronization.
Only after all transfers and parent barriers succeed is an exact private
`service-layout.delegated.json` witness written and synchronized. The complete
Root0644 public receipt is then prepared inside the hidden tree. One
`renameatx_np(..., RENAME_EXCL)` publishes the entire directory; there is no
nonexclusive or multi-directory fallback. The exact empty outer stage is removed
and the public parent is synchronized unconditionally before private completion.

Prepared Root-owned stages can resume. A durable delegated witness permits
continuation using the same nodes. A transfer observed without that witness is
ambiguous: CHOWN alone cannot reopen a service0600/0700 object to replay a lost
flush. That state is preserved and refused for operator reconciliation. An
unclaimed stage, partial authoritative record, replaced node, foreign destination,
link, wrong mode or wrong group is also preserved and refused. No recursive
cleanup, ownership reclamation, empty-directory assumption after delegation or
journal reset repairs such objects automatically.

The actual service startup calls `runtime::installed`, which checks matching real
and effective nonroot UID/GID and then verifies the fixed layout. The bounded,
canonical receipt contains the runtime-pins digest and fixed-order node identities,
never caller-selected paths. Files and directories are opened through retained
parents with no-follow checks. The reader checks ACLs, owners, groups, exact modes,
lease type/link count/zero length, named directory identities and receipt bytes.
Receipt reads use bounded descriptors and metadata snapshots; final directory
observations repeat owner/group/mode checks. Root publishing requires the same
exact public receipt permissions on creation, retry and final acknowledgement.
Client and Root bootstrap pin reads do not require this layout, avoiding a circular
preparation dependency. A receipt is not execution authority or installer completion.

Scoped validation covers 442 Rust cases across both editions, 70 Python plan
cases, and nine real-entry compile graphs: six Mac ARM/Intel with SDK26.5/min15,
two Windows and one Linux. Per edition, 123 CHOWN-only Root cases include the 14
new layout cases and existing TLS lifecycle cases; 97 ordinary capability-free
cases cover runtime, path protection, IPC, supervisor and renewal logic. One
additional parent exercises the real service UID1000/GID1001 with empty
supplementary groups, zero effective/permitted/inheritable/ambient capabilities,
no-new-privileges and seccomp. It tests mutable scratch, immutable Root metadata,
actual leases, replacement refusal and an incorrectly permissioned public receipt.
The separate credential-switching parent has CHOWN/SETUID/SETGID only. These are
offline Linux fixtures and cross-compilation, with no native job loaded.

Delegated scratch contents are mutable service data. A compromised service may
deny availability by changing its own resources; this preparation does not impose
a disk quota or revoke retained descriptors. The startup observation does not
guarantee immutability after return. Native OpenDirectory creation, ACL/flock,
APFS barriers and power loss, launchd loading, hardware/OS coverage, genuine signed
artifacts and full install/update/uninstall/MDM remain unqualified. No clean scoped
review guarantees the absence of every vulnerability.

Apple documents exclusive renaming as a volume capability, so an unsupported
operation must fail rather than silently overwrite ([volume capability](https://developer.apple.com/documentation/foundation/urlresourcevalues/volumesupportsexclusiverenaming)).
Apple also distinguishes filesystem synchronization from drive-cache persistence
([fsync manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fsync.2.html)).
Those interfaces do not replace the pending native qualification. The locally
installed Apple `launchd.plist(5)` manual confirms the existing `SockPathOwner`,
`SockPathGroup`, `SockPathMode` and Unix `SockPathName` keys; plan serialization tests
do not prove that a real daemon has loaded or acquired its sockets.

The same transaction machinery now also prepares [per-user Review resources](review-layout.md)
through a closed Service/Review choice. Existing service names, shape and serialized
receipts remain unchanged: the additional identity field is omitted for Service.
Review uses a distinct namespace, identity commitment and private journal. Its
later validation matrix is recorded with the per-user contract; the 442-case
matrix above describes this earlier service-only source epoch.
