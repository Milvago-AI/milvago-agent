# Initial package delivery

This is an internal source contract. A signed Installer package, native
installation and Apple authorization have not yet been qualified.

MDM approval inputs are prepared separately; see [MDM profiles](mdm-profiles.md).

The native `install-macos-agent` command reads its existing closed request, then
opens a fixed external package before the initial directory transaction:

`/Library/Application Support/Milvago Installer/<edition>/<compiled version>/<compiled target>/`

The directory contains exactly the compiled edition's Agent executable and a
`Payload` directory. The Agent is Root0:GID0/0755; both directories are
Root0:GID0/0700. All ancestors must pass the existing protected-path checks.
`Payload` contains only `binary-source`, `review-source` and `application-source`,
with the existing fixed binary and bundle layouts: 66 files and 99 nodes in
total. Payload directories are0700 and single-link regular files are0600.
The containing application, Safari and Provider retain their complete resources.
Both Review and the containing app also require their distinct stapled ticket at
`Contents/CodeResources`, separate from `_CodeSignature/CodeResources`. The bounded
copy and retained hashes preserve these bytes; they do not validate notarization.
The transport uses MLVRLS02/66 files and refuses the earlier 58-file and 60-file frames. Obtain
and staple tickets before staging, then notarize/staple the final installer.
[Apple workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow).

The package must stay outside the final `Milvago` directory. The existing
foundation producer creates that directory and its own receipts. Prepopulating
it with package files would conflict with its closed initial inventory.
The package's Agent must match the enrolled release's Agent bytes; it is also
the executable later installed for the service. There is no new Root command,
caller-selected delivery path or permission to adopt an unrelated executable.

After bootstrap yields its locked `Source`, the command measures and retains
the package inputs, validates the current release's executable measurements and
all size limits, and copies the three source trees exclusively into the private
installation directory. The existing native binary, Review and complete
application readers independently validate the copied data before a completion
receipt is created. The existing finalization then publishes components and
starts services while the package, source trees and receipts remain retained.

Root-private `package-source.intent.json` precedes copying.
`package-source.complete.json` binds that original intent and the copied objects.
Both are canonical and durable. A complete retry remeasures the same package,
checks the original objects and native observations, and repeats synchronization
without copying again. An unmatched intent, partial tree, substituted file or
changed receipt is preserved and refused. Errors do not imply rollback.

All reads and writes use bounded buffers. The original bootstrap deadline,
release and policy limits survive finalization and the final Source/package
closures. No external identity observer runs after finalization's last checks.
The generic package contains no organization provisioning token: the existing
bootstrap/provision request is delivered separately over the bounded stdin path.

Qualification uses real filesystem operations, the complete initial HTTPS and
service-start fixture, and explicit substitutes for Apple observations. It does
not prove code-signing acceptance, notarization, APFS crash behavior, native
launchd, user consent or the required OS/architecture matrix. Actual package
assembly and native signed qualification remain the next delivery steps.


## Installer project preparation

`scripts/prepare-macos-installer.py` prepares one project per edition/release
from two complete, private candidate trees: ARM64 and x86_64. It retains the
inputs, checks the thin Mach-O target, matching bundle versions/identifiers and
source declarations, then copies both architectures under their compiled target
names. Source declarations are not provenance or signing observations.

The project contains `Root`, `Components.plist`, `Distribution.xml`, a read-only
`Scripts/preinstall`, and `BUILD-UNSIGNED.json` with explicit native build argv.
The component has an empty bundle array to prevent relocation; ownership is
`recommended` (Root:wheel in the archive), preserving the private payload modes.
The component installs at `/Library/Application Support/Milvago Installer`.
The BOM entry for `.` assigns root:wheel and mode `0700` to this Milvago
directory. The preinstall refuses an existing version, redirected parents and other target volumes. It does not enroll, create
accounts, activate extensions or start services.

The preparer rechecks the exact output inventory, modes, retained file identities
and hashes before success. A partial project is preserved and must not be used as
a completed output. Each architecture contains one executable helper plus the
66-file/99-node Payload. The native command selects its compiled target directory;
the caller must choose the matching helper and signed runtime request. `uname`
under Rosetta is not an authenticated architecture selector.

Run preparation only in the isolated build sandbox. The preparer never executes
`pkgbuild`, `productbuild`, signing tools or the candidates. The generated recipe
is for the subsequent native build with a unique reserved version and frozen
inputs. Before submitting that archive for signing, compare each component with
the retained project. Check the destination and root:wheel ownership, the BOM
modes, file sizes and checksums, and the actual payload and script bytes.
Repeat the comparison on the final package using its own digest. Installer
behavior, signatures, notarization and the installed journey require native
qualification.
