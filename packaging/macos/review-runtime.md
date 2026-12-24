# Native review runtime

These are packaging inputs, not an installable or qualified macOS release.
The native DLP confirmation capability remains disabled until its complete
delivery contract, signed package and native qualification have passed.

## Installed layout

The helper bundle is named `Milvago Review.app`; its executable is
`Contents/MacOS/milvago-macos-review`. The signed `milvago-code-verifier`
must be its sibling. All bundle ancestors and executables belong to root,
are not writable by group or others, and contain no redirecting symlinks.
The Review identifier is `ai.milvago.<edition>.review` and its code hashes
must match the complete installed runtime document and release.

For each interactive non-service UID, the installer must provision
`/Library/Application Support/Milvago/<edition>/review-<uid>/`:

- Root owns this directory and all ancestors, with mode `0755`.
- `launcher.lock` and `ui.lock` are empty, single-link regular files owned by
  that UID with mode `0600`; their parent cannot be replaced by the user.
- Each `slot-0` through `slot-15` is root-owned `0755`, contains an empty
  UID-owned `0600` `review.lock`, and has a UID-owned `0700` `scratch` directory.
  A nonempty or busy verifier slot is never repaired or reused automatically.

The Root command `prepare-macos-review-layout` now publishes these resources as
one complete directory. Its bounded stdin selects an existing UID only; NSS and
the OS authentication lookup node independently establish UID/GID, record GUID,
name and directory authority. The public receipt binds a digest of that identity
and the runtime pins. Private journals remain under `installation/review-<uid>`.
The helper and resident launcher verify this real layout before using it and
refuse a changed account identity. Old nested development layouts are not adopted
or migrated. See [the per-user resource contract](review-layout.md).

This creates data resources without creating accounts, installing the app or
loading a LaunchAgent. Root identity metadata is not permission to approve a
request; kernel credentials, code signatures and the existing transport remain
required. UID recycling cannot revoke previously opened descriptors or change
the kernel's numeric ownership of retained data. Native directory-service and
session behavior remain qualification requirements.

Before preparing these resources, the Root producer now admits the complete
installed bundle at `/Library/Application Support/Milvago/<edition>/Milvago Review.app`
against both executable identities from the retained signed release. It retains
and checks the closed tree, then repeats native signature/resource validation
before acknowledgement. See [installed Review admission](installed-review.md).
The future per-user LaunchAgent must use this fixed path. The fresh
`install-macos-review-bundle` [producer](review-installation.md) now places this
closed tree from private authenticated input. Native signed-package delivery and
activation remain required.

Do not create or repair this layout from the unprivileged helper. Installation
and update must reconcile the complete signed package before loading the jobs.
The service's private endpoint, pins and flow-service scratch have separate
requirements; these per-user files do not replace them.

## Session launcher

Render `review-launcher.plist.in` with a plist serializer, including the exact
protected executable path. Load it only in the user's Aqua login session.
It passes only `--resident-launcher`, never content, request identifiers,
approval choices, credentials or a selected UID. The OS supplies the account.

The launcher accepts only coalesced wakeups. Every child uses a fresh application
instance and repeats the signed private-channel handshake. The service keeps the
original request deadline and re-posts only the wakeup once per second while it
waits. The `ui.lock` lease precedes endpoint lookup, authenticated transport and
verifier/helper work, and lasts until process exit, including the final outcome
view and verifier cleanup. It also excludes an
orphan helper left by a previous launcher process.

The launcher never kills a user process. A launch awaiting an OS callback remains
occupied without timeout-based reuse. A thrown, ambiguous launch stops the
launcher; the job does not automatically retry an orderly exit. Recovery requires
reconciliation and reloading the job. Unexpected crashes are supervised with a
30-second throttle. The UI lease remains the final overlap boundary if an old
helper is still alive.

## Native qualification still required

Cross-compilation and the portable gate tests do not qualify LaunchServices,
AppKit, launchd, code signing, filesystem ACLs or the OS identity of a peer.
Verify at least login/logout and fast user switching, helper and launcher crashes,
late or missing launch callbacks, repeated and foreign wakeups, package replacement,
missing or replaced leases, another UID, cancellation, refusal, expiry, and a
successful approval through the original Root transport. Verify cleanup before
reloading, and never infer request transmission from a displayed approval receipt.

## Unsigned manufacturing phase

The source-frozen worker accepts the `review` role and emits the Review executable,
its byte-identical embedded/external Info.plist, empty entitlements and a separate
phase receipt. Review's internal library version stays separate from the shipping
Agent release. This phase is not an installable app: the independently qualified
code verifier must still be placed beside the Review executable before signing
and verifying the whole bundle. No signature, native AppKit, launchd or installation
qualification follows from the structural fixture checks.
