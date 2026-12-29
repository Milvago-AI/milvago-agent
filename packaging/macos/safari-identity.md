# Signed Safari capture observation

The service reads its browser identity from the Root-published
`<edition>/application-runtime.expected` input and the hash-bound `runtime.json`.
It checks the compiled edition, release and CPU, the service UID/GID, and the
exact Safari CodeDirectory hash before starting the authenticated browser IPC
listener. Root ownership, path/ACL/link checks and bounded reads apply to both
files. A different document generation or different service credentials refuses
subsequent requests. The listener keeps its captured identity until restart and
never adopts a new installation generation; there is no independent `browser/.../authority.json`
file to provision.

This reader does not activate the application proxy, request native inspection
or consult provider-retirement/policy state. Its decoded identities are expected
inputs under Root filesystem trust; the IPC transport still authenticates the
actual Safari peer through its signed code requirement. An identity read alone
does not qualify the installed extension or its offline/recovery behavior.

The factory inspector's `safari-bundle` role observes a standalone private copy
named `Milvago Safari.appex`. It is separate from Agent, Review, Verifier and
Provider observations. Its result cannot supply Agent pins, installation
permission, source provenance or evidence that an extension actually runs.

The enclosing verification sandbox must be offline with an empty allowlisted
environment, read-only source/tools, private scratch, resource and output limits,
and an independent process watchdog. The native inspector additionally requires
an actual read-only APFS capture, private ownership/modes, no links, no extended
attributes and deny-only ACLs. It refuses installed copies under `.app` ancestors.
It does not supply a sandbox and must not be used directly on the host as a
substitute for the authorized native qualification bench.

The inventory is closed: four directories and 37 files. These are Info.plist,
the executable, manifest.json, the 33 compiled web-resource names from the frozen
resource recipe, and `_CodeSignature/CodeResources`. Expected lengths and hashes
come from independent post-sign captures. All 41 descriptors stay retained and
their names, identities and hashes are rechecked around Security.framework's
path-based inspections. A close error consumes all owned handles and invalidates
the result. There is no silent allowance for another file or embedded profile.

Role5 requires the exact current10-field Safari Info dictionary, the Safari
identifier, the expected Team, and the two exact Sandbox/browser-group
entitlements. Apple documents App Sandbox configuration and
`com.apple.security.application-groups` as unrestricted macOS entitlements in
[Creating distribution-signed code for macOS](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac/).
This does not extend to the Provider's or containing app's Network Extension
claims. A genuine signing recipe that adds another entitlement requires an
explicit revised contract and qualification; the observer never ignores it.

Every architecture must contain the exact independent canonical Agent-pin bytes
in its unique mapped RX `__TEXT,__mlv_spins` section. The source's unsigned entry
recipe is also checked: one LC_MAIN, the system dyld, closed load commands,
matching stub/GOT/indirect/nlist entries, strong ordinary Foundation ordinal,
and the zero-addend `_NSExtensionMain` chained binding. Every chained write is
bounded to the permitted data segments; a second binder is refused. The current
recipe is SDK26.5/minimum15.0. The byte predicate accepts unsigned forms for its
portable tests; the actual observation additionally requires the real complete
Developer-ID/CMS/CodeDirectory/resource signature through the native backend.

The constructor accepts a coordinator source reference to bind requested context.
Safari's current Info does not contain that reference. The output explicitly
states that no signed source declaration or source provenance was observed.
Expected Agent-pin bytes are compared, not authenticated or manufactured here.
No JSON report can be imported as a typed native observation. The complete signed
containing-app/composite observer remains a separate installation dependency.

`ExpectedUnsignedSafariBundle` and `inspect_safari_bundle_build` additionally
retain both prepared before-sign and signed captures. The unsigned tree has
exactly three directories and 36 files; signature-directory/seal slots remain
absent. Both roots and all retained nodes must be distinct across captures.
Info and all 34 web resources must have identical lengths, hashes and bytes.
The executable may differ only by the existing bounded thin Mach-O signing
allocation predicate. The native signed observer is then called while both
trees remain held; all hashes and path/descriptor identities are checked again.
Any failure, including closure, invalidates the result without repairing either
tree. This does not observe a compiler or signer job. Universal signed-only
observations remain supported; correspondence currently requires one thin
architecture per independent capture pair.

The CLI reads one closed JSON request of at most16KiB, with no arguments. It
uses `role: "safari-bundle"`, schema1, edition, Team, release, source_sha256,
architectures, an absolute artifact path, executable/info/resource_seal capture
parts, 34 resource parts in the public `SAFARI_RESOURCES` order, and canonical
`agent_pins` text. Every capture part contains only bytes and sha256. Optional
`build_input` contains only artifact, executable, info and 34 resource captures.
A present null/incomplete/divergent input refuses without falling back to the
signed-only path. Profile, seal inside build_input and unknown/duplicate fields
refuse. Errors never echo input values. Byte correspondence becomes true only
after the complete native comparison and signed observation succeeds; source
and signer provenance, pin authentication and installation flags remain false.

Portable tests, unsigned cross-links and structural synthetic FAT cases are not
positive Apple signature, native filesystem, dyld or Safari runtime qualification.
No Apple account or genuine identity is available in this local work. Native
positive and negative observations, source/signer correspondence, notarization,
complete installer and OS matrix remain required. A scoped clean review does not
guarantee that all vulnerabilities are absent. See Apple's separate
[Safari distribution guidance](https://developer.apple.com/documentation/safariservices/distributing-your-safari-web-extension).
