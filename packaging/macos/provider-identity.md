# Captured signed network Provider identity

The `macos-artifact-identity` API `ExpectedProviderBundle` and CLI role
`network-provider-bundle` observe a separate captured system-extension bundle.
They never yield an Agent identity or authorize Agent pins. The containing app,
Safari signature, build correspondence and actual signer operation remain
separate requirements. No production Apple account or signature is qualified.

The root basename is exactly
`ai.milvago.<edition>.network-proxy.systemextension`. The closed tree has eight
directories and nine regular files: Info.plist, MacOS/milvago-network-proxy,
Resources/milvago-agent-pins.json, four Resources/<language>.lproj/InfoPlist.strings,
embedded.provisionprofile and _CodeSignature/CodeResources, all under Contents.
The coordinator supplies independent post-sign lengths and SHA-256 captures for
every file and canonical expected pins bytes. Self-reported pins are not authority.

The non-root factory retains 17 entry descriptors plus ancestor anchors on a
read-only APFS capture. Directories are private0700, files0600 with one link;
links, aliases, extra entries, granting ACLs and extended attributes refuse.
Info is at most64KiB, pins8KiB, each locale4KiB, profile1MiB, seal2MiB and all
files together128MiB. These permissions describe private captures, not installation.
Hashes, names and metadata are checked before and after native code validation;
all owned descriptors are consumed even if one close reports an error.

The native observer requires the exact fifteen-field SYSX Info dictionary,
MLVTransparentProxyProvider class, byte-identical embedded Info in every slice,
the six Provider entitlements in provider-build.md, Developer ID identity,
hardened runtime, embedded CMS/CodeDirectory, strict resource sealing and offline
local certificate trust. Native inspection is unavailable on Linux. Portable
fixtures and unsigned Intel/ARM cross-links are not positive signature tests.

Apple requires provisioning for the restricted Network Extension entitlement.
The profile must be at Contents/embedded.provisionprofile. This observer treats
it as opaque captured bytes; it does not decode undocumented CMS/DER profile
structures or claim Apple authorization, expiry/revocation freshness, launch,
notarization, source/compiler provenance or installability. The CLI reports
profile_authorization_verified=false even after a successful native observation.
A future genuine signing phase must obtain the appropriate Developer ID profile,
embed it before signing, bind the build to the signed output, and qualify native
OS authorization and lifecycle before delivery. No profile is invented here.

Primary references: [Network Extension entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension),
[TN3125 provisioning profiles](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles),
and [system-extension installation](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers).

## Prepared build correspondence

`ExpectedUnsignedProviderBundle` and `inspect_provider_bundle_build` bind a
prepared pre-sign payload to the complete signed Provider observation. This input
is later than the partial unsigned worker stage: actual Agent pins and a genuine
opaque Developer ID profile must already have been embedded. The observer does
not fabricate or authorize those inputs. Entitlement files and worker receipts
are outside this closed payload tree and cannot substitute for captures.

The input has exactly seven directories and eight files: all of the signed
payload except _CodeSignature and CodeResources. Both captures remain on read-only APFS throughout comparison and native
signature checks. Their ancestor descriptors stay retained, protected and
revalidated; the ancestor filesystems are not all required to be read-only. Aliased roots or files, unexpected entries, changed metadata,
resource bytes or captures refuse. All seven non-executable files must remain
byte-identical, including Info, pins, four locales and profile. The executable
may change only by the existing bounded Mach-O signing allocation delta. This
first build profile accepts one thin architecture; it does not qualify a universal
build. The signed-only observer still supports its declared architecture set.

The CLI optionally accepts build_input with exactly artifact, executable, info,
pins, provisioning_profile and four locales captures. The captures have only
bytes and sha256; the artifact is the prepared input root. Null, duplicate,
unknown and cross-role fields, altered resources, fat build expectations and
identical input/output roots refuse. Linux has no positive native fallback.

Only a complete successful native result sets
build_to_signed_byte_correspondence_verified. It still leaves compiler/source
provenance, actual signer-operation observation, profile authorization, fresh
revocation, notarization, installation and native lifecycle unproven. Portable
inventory and byte-delta tests use synthetic allocation/profile bytes; they do
not authenticate an Apple signature or profile. Native positive and adversarial
captures remain required before this build observation can support delivery.
