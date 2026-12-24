# Native CA deployment profile export (internal)

`export-macos-tls-profile` is a Root-only entry point with no arguments. It
publishes a public deployment bundle at the fixed `proxy-trust` directory below
the edition's protected application-support directory. It does not install a
profile, change trust, send an MDM command, activate a provider or delete anything.

The input is the real enrolled Root Source with matching anchors, runtime,
account GUIDs and machine, and current Mac VerifiedInputs. The native-only routing
projection must be nonempty, sorted and exactly match the validated TLS material.
Community's current native hooks remain closed; no browser/catalogue fallback is
introduced. A managed issuer/source completion and actual TLS import completion
are mandatory. Externally supplied manual TLS material is not automatically
promoted to a Milvago-owned CA deployment profile.

The [current TLS policy snapshot](tls-policy.md) supplies fresh signed documents
while the Root enrollment archive and original issuer/import stamps stay
unchanged. Refreshing that data does not install trust, rotate the CA or replay
an existing profile publication.

For an initial generation, the import witness uses the existing import-source digest unchanged. It retains
Root-private canonical intent/complete records, the matching inner generation
receipt, the retained generation/certificate directories and all three actual
directory identities. Every public certificate/document
is compared with the validated Root input. The service-owned key directory is
checked only through parent-relative metadata: inode, UID, GID and mode. Its
current key bytes and confidentiality are not established by this observation.
The original managed issuer/source records and both anchors remain retained and
checked throughout export. These are filesystem consistency checks, not execution,
signing or operating-system trust capabilities reconstructed from JSON.

After a [managed renewal](tls-renewal.md), the exporter reads live material from
the actual current private envelope and checks its installed generation, nodes,
receipt and public bytes. It still retains the original issuer and initial
import records as provenance. Expired original leaves remain archival data.
Pending renewal publication or retired cleanup must be reconciled first. This
new path has scoped portable renewal/export validation and does not install or
assert OS trust. Native trust delivery and observation remain unqualified.

The CA must be P-256 with a real valid self-signature, matching inner/outer
algorithms, bounded validity, path length zero, certificate-signing key usage and
serverAuth purpose. Critical NameConstraints must have the exact canonical DER
for the selected DNS subtrees; hidden minimum/maximum distances, excluded or
broader scopes and unknown critical extensions refuse. This avoids relying on
unsupported name-distance fields in the pinned parser. DNS subtrees include
descendants. They are not a per-application trust boundary, and their enforcement
by macOS and individual clients remains to be qualified.

Five deployment files are produced: `local-ca.der`, `ca.mobileconfig`,
`mdm-install.plist`, `mdm-remove.plist` and `trust.json`. No issuer/leaf private key,
credential, hardware UUID or device-target UDID is exported. The profile has one
`com.apple.security.root` payload and declares System scope. Its identifier binds
the full installation and CA hashes; profile/payload/command UUIDs are distinct,
fresh v4 values. InstallProfile embeds the exact profile bytes. RemoveProfile
uses the profile's PayloadIdentifier, not a payload identifier or UUID. The
manifest records hashes, declared profile scope, encoded DNS constraints and
`trust_state=not_observed`; it makes no installed/trusted assertion.

A durable Root-private `tls-profile.intent.json` precedes data writes. Existing
intent, final or stage refuses before UUID generation. Files are Root0644 under
Root0755; these are public certificates and deployment data. Completion is synced
inside the stage as `publication.json`, material writers close, then all five
files are re-read after the final observation. A single exclusive rename publishes
the whole bundle. Errors retain state for reconciliation, without adoption, reset,
overwrite or replay. A lost acknowledgement can leave a complete final bundle.
The containing app/installer still needs wiring to review and deliver this output.

Apple's [Big Sur security notes](https://developer.apple.com/documentation/macos-release-notes/macos-big-sur-11_0_1-release-notes)
state that Root alone no longer suffices for admin-domain trust changes.
Modifying admin-domain trust on macOS11+ requires interactive administrator
authentication, per those release notes; this requirement concerns modifications,
not the read-only `SecTrustSettingsCopyTrustSettings` operation. The
[API/header prose](https://developer.apple.com/documentation/security/sectrustsettingscopytrustsettings%28_%3A_%3A_%3A%29)
may retain older Root-exemption wording. A daemon cannot silently replace the
interactive step. On macOS13+, a manually installed certificate profile is not trusted
for TLS by default; further verification/action in Keychain Access may be needed.
Apple documents the distinction for [manual and managed certificates](https://support.apple.com/en-nz/guide/deployment/depb5eff8914/web).

An authorized administrator or MDM service must perform deployment. The
[certificate payload](https://developer.apple.com/documentation/devicemanagement/certificateroot),
[installation command](https://developer.apple.com/documentation/devicemanagement/installprofilecommand/command-data.dictionary)
and [removal command](https://developer.apple.com/documentation/devicemanagement/remove-profile-command)
follow Apple's schemas. Generated requests have no device target or delivery
authority. MDM channel rights, signing/encryption and actual acknowledgements
remain external. Manual profiles require GUI/admin handling. The removal request
is prepared upfront and remains readable after policy expiry, without reloading
fresh policy. Its existence proves no removal; separately added user/admin trust,
client caches and all native cleanup effects must still be checked. An MDM-owned
profile must be removed through its management service.

System-scope CA trust applies across applications, subject to client/platform
behavior. The application proxy continues to select native application flows;
browser detection and Safari delivery remain independent. Exporting this bundle
does not broaden browser proxy routing. Native client trust/pinning behavior and
approval UX remain unqualified.

Portable tests exercise real issuer→import→export storage, cryptographic signature
checks, an independent plist parser and source/identity/fault mutations. They do
not qualify Keychain, Security/MDM, GUI approvals, APFS durability or the native OS
matrix. The 30-second Source budget is checked between steps and after closes;
blocked native/filesystem calls still need an external supervisor. Automatic
renewal/rotation, coordinated install/update/uninstall and native trust observation
remain required. Public macOS/Safari availability stays unchanged.
