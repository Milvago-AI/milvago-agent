# Complete application signature capture

`ExpectedApplicationBundle` and `inspect_application_bundle` observe one complete
fixed `Milvago Community.app` or `Milvago Enterprise.app`. The separate CLI role
is `application-bundle`; it accepts no child paths. Optional `build_input`
selects the separate prepared-build correspondence path described below.
Safari is fixed at `Contents/PlugIns/Milvago Safari.appex`; the Provider is fixed
under `Contents/Library/SystemExtensions` with the edition-specific identifier.

The containing app has twelve Info keys, six exact entitlements, eight locale
files, an opaque `embedded.provisionprofile` and a resource seal. Its identifier
is `ai.milvago.<edition>` without a role suffix. Every locale pair is ordered
`Localizable.strings`, `InfoPlist.strings`, in en/fr/es/pt-BR order.

The expected input captures all 58 files: twelve outer files, 37 Safari files and
nine Provider files. All three executable captures are bounded to64MiB each,
and the aggregate is bounded to128MiB. The typed child expectations must use
the same edition, Team, release, source reference, architecture sequence and
canonical Agent pin list. The containing-App constructor requires exactly one
thin architecture and an independent `ExpectedApplicationAgentPins` expectation.
The CLI requires `root_agent_pins`, exactly256 lowercase hexadecimal characters
encoding the canonical128-byte `__TEXT,__mlv_rpins` section. Context, reserved
bytes and the selected Agent pin are checked independently; the selected pin
must belong to the common child union, without inferring CPU from its sorted
position. The retained executable FD is compared before an opaque observation
is returned. The v2 producer then compares this pin with the Agent actually
selected from native observations for that target. These comparisons add no
signer, source or release authority of their own.

The source reference is coordinator context, not a
source declaration proved by the containing app or Safari signature.

The native observer requires the same bounded offline verification sandbox as
the standalone observers, a non-root caller and an independent, private,
read-only APFS capture. It retains77 distinct node descriptors plus root and
ancestor descriptors. Child roots are owned once by the outer inventory and
borrowed by the child validators. Every payload is hashed before and after
the three actual static signature, CodeDirectory, CMS and resource checks.
Names, node identities, modes, ACLs, xattrs and immutable mount status are also
rechecked. Any error, including closing an owned descriptor, discards all three
observations. Standalone Safari/Provider APIs continue to reject app ancestors.

The result has no conversion to Agent authority. Profiles are opaque byte
captures; pin equality does not authenticate the pinned Agent. This API does
not prove profile authorization, source or compiler provenance, a signer
operation, byte correspondence to an unsigned complete app, the containing
app's entry recipe, fresh revocation, notarization, install permission or a
working runtime. It must not authorize activation, package release or service
creation. Actual Apple signatures, native APFS/ACL/CF behavior and installation
remain qualification requirements. Linux fixture tests and unsigned links
provide narrower evidence only.

# Prepared-build correspondence

`ExpectedUnsignedApplicationBundle` / `inspect_application_bundle_build`
compare two independent immutable captures and return a separate
`SignedApplicationBundleBuildObservation`. Prepared inputs already contain
both opaque Apple profiles and the Agent pins. They have 55 files and 77 retained
nodes: the three signature directories and their three resource seals must be
absent. All other fixed names match the signed 83-node/58-file inventory.

The constructor binds the 52 non-executable prepared captures to their signed
counterparts. Each executable must be a smaller thin Mach-O for the same one
architecture. The native reader retains both complete trees, refuses aliases
between all nodes and roots, hashes every payload before/after and compares
the 52 resources byte-for-byte. Only the existing bounded signing allocation
delta is accepted for each executable. All three real signed-role observations
are then required using the retained descriptors, without opening a third tree.
Failure or a close error discards all three results together.

CLI `build_input`, if present, must be a nonnull closed object with the one
outer `artifact` path, `executable`, `info`, `provisioning_profile`, eight
`locales`, and two fixed nested capture objects. `safari` contains `executable`,
`info` and 34 `resources`; `provider` contains `executable`, `info`, `pins`,
`provisioning_profile` and four `locales`. They have no paths, seals, pins input
strings or identity overrides. Invalid input never falls back to signed-only
inspection. The whole request remains bounded to16KiB.

This API proves bounded byte correspondence only. It does not observe a
compiler or signer operation, authenticate a source tree or Agent pins, or
grant profile, activation, runtime or installation authority. The signed-only
and prepared-build APIs remain separate; both complete-App paths require one
thin architecture. The portable
whole-app delta test uses actual unsigned App/Safari links as byte carriers and
a distinct copy of App bytes for the third executable; that third carrier is
not a real Provider link. Synthetic allocations/resources are not signatures.
