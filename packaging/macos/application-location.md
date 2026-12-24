# Containing application location contract

Status: source contract and bounded portable tests only. This does not provide
an installer, activate a System Extension or qualify native macOS operation.

The edition-specific installation roots are `/Applications/Milvago Community.app`
and `/Applications/Milvago Enterprise.app`. Safari runs below the fixed
`Contents/PlugIns/Milvago Safari.appex/Contents/MacOS/milvago-safari-extension`
suffix. The commercial feature uses the Enterprise display path while retaining
its existing `commercial` signing namespace. No legacy Library path, user
Applications directory, symlink alias or second copy with the same identifier
is accepted. Authority data remains under `/Library/Application Support`.
Unsigned resource staging named `Milvago Browser.app` remains staging only.

## Stable installation

The native guard retains descriptors for `/`, the exact `/Applications` parent,
and the immediate edition app. All three must be directories on APFS with
ownership enabled, root-owned, without extended allow ACLs or world write.
Only the exact Applications parent may be group-writable; its group ID and
exact permission mode are not fixed. The app must not be
group-writable and must have `UF_IMMUTABLE`; append, opaque and system immutable
flags are refused. The app and Applications must share a device. Descriptor and
named-inode metadata, including flags, are compared before and after validation.
A close failure refuses the operation and latches future native admission shut.
The strict parent metadata comparison can conservatively refuse an in-flight
RPC when another application is installed or removed during the check.

The complete app tree is walked without following links. Every entry must be a
root-owned directory or single-link regular file, on the same device, with no
group/world write, set-id bits or extended allow ACL. Limits are 4,096 nodes,
depth 32, 64 MiB per file and 128 MiB total. Those bounds must be re-evaluated
against actual packaged artifacts; exceeding a bound refuses the installation.
The flag is not recursive. The protection assumes root remains trusted and a
fresh-inode installation has not left writable descriptors with other users.
The pure metadata predicate is test scaffolding, not native identity evidence.

Safari retains both the outer app and its appex throughout live and static
Developer ID, hardened-runtime, release, CDHash and sealed-resource checks.
The general Agent protected-directory policy remains unchanged.

## Required publication and upgrade transaction

The future root installer must prepare fresh inodes in private staging; verify
full inventory, release reservation and all role signatures/pins; and quiesce
all consumers before changing the existing app's flags. An immutable candidate
cannot simply be renamed into place. Releasing an old immutable app creates a
transition in a group-writable parent: a journal, exclusive publication that
never overwrites a foreign entry, retained descriptors and recovery are required.
After publication, set the immutable flag through the retained app descriptor,
then recheck named inode, flags, complete tree and signatures before activation.
Failures and crashes must reconcile safely before consumers restart. Rollback,
uninstall and MDM paths need the same controls. Never clear a flag by following
an unverified path or delete a conflicting foreign installation.

[Apple's System Extension installation contract](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers)
requires the extension in `Contents/Library/SystemExtensions` of an eligible
containing app. The actual framework/MDM behavior with this flag and the complete
publication lifecycle still need native qualification; a cross-compile is not
such evidence. The flag model follows
[Apple chflags](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chflags.2.html)
and [XNU vnode authorization](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_subr.c).
