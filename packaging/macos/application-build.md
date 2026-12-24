# Unsigned containing application phase

The closed `containing-app` role in `scripts/build-macos-native.py` compiles the
actual `packaging/macos/safari-app.m` source with Clang and links it against
AppKit, Foundation, SafariServices, SystemExtensions, NetworkExtension,
CoreFoundation and Security using the provided macOS 26.5 SDK. The build
links 26 C and Objective-C translation units.
The offline Linux worker never executes the resulting app.
The source, edition and Agent release come from the same immutable source
snapshot and resource reservation as the other native roles. No input chooses
another source, entry point, framework list or shell command.

The output is twelve files under a private unsigned stage:

- `Application/Milvago Community.app/Contents/` (or `Milvago Enterprise.app`):
  `MacOS/milvago-safari-app`, `Info.plist` and eight localized resource files;
- `Signing/containing-app.entitlements`;
- `UNSIGNED_CONTAINING_APP_PHASE.json`.

The twelve-field Info dictionary remains byte-identical inside and outside the
Mach-O executable. These twelve fields do not contain a source hash; the
unsigned phase receipt associates source and output without attesting provenance.
The binary keeps the Safari settings action and adds the independent application
network activation and retirement controllers. The six entitlements are App Sandbox,
System Extension installation, the app-proxy-provider-systemextension capability,
`com.apple.application-identifier=<Team>.ai.milvago.<edition>`,
`com.apple.developer.team-identifier=<Team>` and the single application group
`<Team>.ai.milvago.<edition>` under `com.apple.security.application-groups`.
The activation identity checker requires this exact set. The edition is
`community` or `commercial`, independently of the visible app name.

The worker checks the application, controller and identity classes and
lifecycle symbols. The executable carries a 128-byte `__TEXT,__mlv_rpins`
section binding the expected agent CDHash to the edition, team, release,
architecture and source digest. Matching this section to the input verifies
the embedding step. The delivery coordinator must authenticate the agent
measurement separately.

Build and verify the Safari extension and the network provider separately
before assembling the app. A successful unsigned build does not establish
installability, signature validity, notarization or native approval.
See [activation](activation-controller.md), [retirement](service-retirement.md)
and [installation paths](application-location.md) for the corresponding checks.
