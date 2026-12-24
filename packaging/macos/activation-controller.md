# macOS activation controller

The containing app has independent Safari settings and application-network actions.
No activation occurs at launch. Closing its last window leaves it running so a
pending macOS approval request is not silently abandoned; Quit ends the process.

Before any OS request the app retains the fixed Applications bundle anchor and
checks its own running and installed Developer ID signature, hardened runtime,
compiled Team/edition/release, exact entitlements and matching CDHash. The complete
nested seal and separate Safari/provider signatures are checked. The installer
must publish a root-owned protected APFS tree and immutable app as required by
`macos-safari/native/application.c`; this controller does not install that tree.

Activation is serialized with a generation token. Approval, reboot, querying,
configuration saving/reloading, start submission and observed connection remain
separate states. An uncertain operation requires quitting and reopening; it is
not automatically retried or rolled back. A first disconnected observation after
a start, including through disconnecting, cannot authorize another start without
an intervening observed connecting/connected state. Connection is never labeled
DLP protection.

After activation, exactly one enabled provider with the expected signature,
release and CDHash must be observed. The system copy is checked with its own
root-owned no-follow APFS path and tree, independently of the app anchor. Updates
allow only older canonical three-part versions or exactly the same signed bytes.
Foreign, ambiguous, uninstalling and changed same-version providers are refused.

Only the calling app's transparent proxy configurations are loaded. The controller
accepts at most one exact provider/protocol/schema, leaves foreign configurations
untouched, and never deletes configurations. After validating the operation with
the privileged service, the app reads the full list again before saving. An empty
list must still be empty. An existing disabled configuration must still be the
only recognized configuration and must be stopped. The app reloads a saved
configuration, validates the operation again and reads the list before starting.
It uses the newly read enabled manager and checks the permission immediately
before the start. A connection already active on entry can only be observed.
If it stops during validation, the app leaves it stopped. These checks do not
lock preferences against a later change.

The app shows a check in progress while the privileged service settles the
operation. A missing or mismatched acknowledgement requires reconciliation,
even if a connection notification arrives later. On confirmation, the app
checks the observed connection and the installed identity again before showing
a connected status. This status gives no assurance about policy enforcement.

The app requests sandbox, System Extension installation and the Developer ID
app-proxy-provider-systemextension entitlement plus the exact macOS application
and Team identifiers and the single Team-prefixed application group (six keys).
The containing app and Provider share that group for the planned authenticated
lifecycle channel; this entitlement does not implement the channel or authorize
Root cleanup. The Provider requires its own application
identifier, Team identifier and four capabilities (six keys). The iOS
`application-identifier` alias is refused. Safari remains a closed two-key profile
(sandbox and browser App Group); the checker now refuses extra signing identity
keys for that role too. No genuine Safari signature has qualified this shape. If
a future signing pipeline adds identity keys, it needs an explicit revised Safari
contract and native validation, rather than silently accepting them. Portable
factory tests cover these dictionaries; they do not execute the Objective-C
signature checker. Genuine provisioning/signatures,
Agent pin provenance, native approval/reboot/MDM/coexistence and installer/update
qualification are still required. Portable state tests and unsigned cross-links
cannot establish those properties. Host network/trust settings are never modified
by the offline fixture. Source review assumes trusted root and a quiescent installer.
