# Unsigned network-provider phase

`scripts/build-macos-native.py --role network-provider` builds the fixed endpoint
binary `milvago-network-proxy` with `network-extension` using the frozen Agent
release. It does not activate a system extension or change the host network.
Run only inside the existing offline, resource-bounded Linux build sandbox.

The output is a partial factory stage, containing eight files:

- `Provider/ai.milvago.<edition>.network-proxy.systemextension/Contents/MacOS/milvago-network-proxy`;
- the same bundle's `Contents/Info.plist`;
- its four `Contents/Resources/<language>.lproj/InfoPlist.strings` files;
- `Signing/network-provider.entitlements`;
- `UNSIGNED_NETWORK_PROVIDER_PHASE.json`.

The bundle directory has the `.systemextension` suffix; its identifier does not.
Its fifteen-field Info dictionary identifies a SYSX bundle and the source-owned
`MLVTransparentProxyProvider` class. The external plist is copied byte-for-byte
from the validated embedded Info section. The requested entitlements are App
Sandbox, outgoing networking, the exact Team/edition App Group,
`app-proxy-provider-systemextension`, `com.apple.application-identifier` and
`com.apple.developer.team-identifier` (six keys). The application identifier is
`<Team>.ai.milvago.<edition>.network-proxy` under this factory contract. No incoming-network, system-extension
installation, debugger or Endpoint Security entitlement is added to this role.

The runtime additionally requires a protected
`Contents/Resources/milvago-agent-pins.json` derived from the actual signed Agent.
This unsigned phase deliberately does not invent those pins. Its receipt sets
`needs_signed_agent_pins=true`, and never claims signature, source-to-signed
correspondence, global release availability or installability. The containing
app and activation configuration remain separate factory work. Real linked
provider/class presence, signed resources, provisioning entitlements, and the
complete native lifecycle must be qualified before delivery. A genuine Developer ID
provisioning profile must be embedded at `Contents/embedded.provisionprofile`
before signing; this unsigned phase produces none. The separate
[Provider identity observer](provider-identity.md) requires and hashes that opaque
profile but does not authorize its entitlements or establish build correspondence.

The provider must eventually be embedded under the containing app's
`Contents/Library/SystemExtensions/` and activated with SystemExtensions.
The fixed edition-specific Applications paths and their protected-directory
guard are implemented in source. Transactional publication into that location
and native qualification are still required before that integration.
Do not copy a second app with the same identifier or bypass identity checks with
symlinks. See Apple's [system-extension installation contract](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers)
and [Network Extension entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension).
