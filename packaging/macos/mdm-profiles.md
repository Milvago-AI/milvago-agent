# MDM approval profiles

These unsigned profile generators prepare deployment inputs. They do not install
profiles, sign a release, enroll a device, activate a service or qualify macOS support.
Run them with isolated Python in the offline assembly sandbox. The only CLI
identity input is the release signing Team ID; no secret is required.

`scripts/render-macos-mdm-profile.py --edition community --team-id <TEAM>`
emits an XML configuration profile on stdout. Use `--edition commercial` for
that edition. The System Extensions payload approves only
`ai.milvago.<edition>.network-proxy` for the specified team. Optional
`--allow-unattended-removal` permits the containing app's deactivation request
for that same extension without an administrator prompt. It does not perform
removal. Profile and payload identifiers are stable across regeneration and
release upgrades; each edition, team and role has a distinct identity.

Deploy through the MDM device channel on a device with user-approved MDM, using
the organization's reviewed assignment scope. Apple does not support manual
installation or user enrollment for this payload. Browser detection and Safari
remain independent of application-proxy approval.

Installing an approval can complete a pending extension activation, and removing
the approval can deactivate the extension. Order profile changes with the actual
installer, containing app and owned lifecycle transaction. Other installed
profiles combine with this payload, so inspect the effective device policy too.
This output grants no team-wide extension approval and makes no change to
permissions for other apps, trust anchors, enrollment or browser policy.

Before assignment, compare the Team ID and exact bundle ID with the genuine
signed package, verify provisioning/notarization and complete the native release
recipe. Profile syntax and unit tests do not prove delivery through an MDM server,
OS approval, runtime readiness, update recovery or uninstall cleanup. Intune/Jamf
delivery and the Mac 15/26 Intel+ARM and 27 ARM matrix remain unqualified.

References: Apple's [System Extensions schema](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.system-extension-policy.yaml)
and [management behavior](https://developer.apple.com/documentation/devicemanagement/systemextensions).

## Safari extension permissions

Use the organization's effective shadow settings from the authenticated
`/api/shadow/settings` response. Generate the declaration again whenever the
monitored services or domains change.

```sh
python3 -I scripts/render-macos-safari-declaration.py --edition community --team-id "$SIGNING_TEAM_ID" < shadow-settings.json > safari-declaration.json
```

Assign the declaration through declarative device management for the intended
users on supervised Macs. It keeps the signed Milvago Safari extension active,
allows the exact domains of enabled services, and denies other domains for
that extension. Refresh the assignment when its server token changes. The
organization's signed collection policy still controls which events the agent
accepts. On an unmanaged Mac, the user grants Safari access to monitored sites
in Safari's extension settings.

[Apple Safari extension settings](https://developer.apple.com/documentation/devicemanagement/safariextensionsettings)

## Check the targets before MDM assignment

Run this read-only check on macOS with the Apple command line tools. Work on
a frozen copy of the signed app, the original generator outputs and the same
effective settings export. Use canonical absolute paths without symbolic links.
The Safari generator accepts unambiguous UTF-8 JSON up to 4 MiB. Duplicate
keys are rejected, even when both values match. The full
`--allow-unattended-removal` option must be present at both generation and
verification if the organization explicitly selects that permission.

```sh
python3 -IB scripts/check-macos-mdm-targets.py \
  --edition community --team-id "$SIGNING_TEAM_ID" --version "$RELEASE" \
  --app "$SIGNED_APP" --network-profile "$NETWORK_PROFILE" \
  --safari-declaration "$SAFARI_DECLARATION" < shadow-settings.json
```

For Enterprise use `--edition commercial` with that edition's inputs.
The check compares the exact unsigned profile and declaration bytes, then
verifies the containing app, provider and Safari extension. It checks the
Developer ID requirement, bundle versions, executable names, architectures
and signed entitlements. It does not assess notarization, revocation,
provisioning validity or the source of the settings file. Keep the profile
digests with the release evidence. Recheck effective permissions after MDM
assignment, including settings from other profiles. The
[Apple Safari settings schema](https://raw.githubusercontent.com/apple/device-management/release/declarative/declarations/configurations/safari.extensions.settings.yaml)
describes the user scope on supervised Macs and domain precedence.
