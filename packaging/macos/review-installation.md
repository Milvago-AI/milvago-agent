# Fresh Review bundle placement

This is an internal contract for `install-macos-review-bundle`. It is not a
qualified installation recipe. The command accepts no arguments or stdin,
requires the existing service identity/enrollment and activates no job or app.
The complete coordinated installer and native signed-package qualification remain
incomplete.

The only incoming tree is `/Library/Application Support/Milvago/<edition>/installation/review-source/Milvago Review.app`.
Installation/source/app directories and all nested directories are Root0:GID0
0700. Its four files are Root0:GID0 0600, nonexecutable, single-link regular files:
Info.plist, the Review executable, its sibling code verifier and CodeResources.
The existing closed seven-node tree and size bounds apply. Unknown entries,
redirecting links, granting ACLs and bundle extended attributes are refused.
The inputs remain preserved; they are neither executed, reset nor adopted.

`ReviewSourceObservation` is an opaque retained native handle distinct from the
installed observer and immutable factory captures. It derives the path itself,
retains eight path descriptors and seven children, authenticates both complete
executable sizes/SHA/context/pinsets from the retained signed runtime release,
requires Runtime+LibraryValidation0x12000/nonAdHoc, matches external Info to every
embedded section, and checks the whole native signature/resource seal offline.
Info/CodeResources measurements serve only to copy and recheck this authenticated
tree. They do not become independent factory expectations or signing authority.

The bounded reader accepts four closed file identifiers, explicit offsets and at
most64KiB per call, reading only retained readonly descriptors. It checks metadata,
named identities and exact inventory before and after reads. Revalidation repeats
all four hashes and the native signature/seal checks. There is no caller path,
file-name selection, deserializer or portable native-success fallback.

New placement requires a fresh verified release, current signed policy and the
original30-second operation budget established before native observations. The
source stamp binds the complete release, runtime/provision/enrollment documents,
both service account GUIDs and machine. The Root release key matches the provision
and differs from the policy key; its initial Root selection does not independently
authenticate Milvago.

Before any intention, actual inherited file allowance must accommodate both
executables and all measured resources. Only service-binary and Review placement
have a128MiB worker file ceiling. The eighteen older operations remain64MiB.
Both operations retain tighter inherited soft/hard limits; none are raised.

The producer exclusively persists a private `review-bundle.intent.json`, then
creates `.review-app.pending`0700. It creates only the three fixed directories
and four fixed files, streams bounded chunks under the original budgets, hashes
the bytes, synchronizes them, fixes their final modes while the app root remains
private, reopens readonly descriptors and closes every writer. The exact complete
tree, all file hashes and source native checks are repeated after observations.

A pure release/policy/original-time check immediately precedes the exclusive
directory rename to `Milvago Review.app`; no slow hash, native observer or filesystem
read intervenes. The renamed app remains0700. After synchronization, a second pure
lease immediately precedes chmod0755. There is no executable public temporary app.
The fixed target's files have Root0:GID0 ownership,0755 directories/executables
and0644 Info/CodeResources. The source remains private and unchanged.

The actual [installed Review observer](installed-review.md) then independently
checks the published app. The producer reinspects source and output, writes a
private `review-bundle.complete.json` binding the intention and eight object IDs,
and repeats checks after the last observation. Native handles and the Source are
closed explicitly; the original release/policy/time budgets are checked again
after all closes and still apply to the final ACK.

Any existing intention, completion, stage or target is preserved and refused,
including identical bytes. There is no automatic overwrite, adoption, retry,
cleanup or rollback. Failure between rename and chmod can leave an app0700.
A late failure can leave public code or even completion data without a successful
ACK. Neither filesystem completion nor this observer authorizes execution, user
approval or activation; consumers repeat their own native admission.

No genuine Agent/package manufacture, unique release reservation, complete
approved source/browser/identity/tool freeze or Apple signing authority is acquired.
Native signature-positive CF/Security/APFS/ACL, IO/close errors, power loss, actual
installation/per-user loading and the full supported OS matrix remain unqualified.
Root and serialized installation are trusted; later Root changes are possible.
Offline trust does not establish fresh revocation, historical timestamp validity
or notarization. Scoped tests/reviews are not an absolute absence-of-vulnerabilities
guarantee.
