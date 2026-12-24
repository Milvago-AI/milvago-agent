# Root-private fresh provisioning import

The zero-argument `import-macos-provision` command is wired to the Mac
portable-proxy builds of Community and the actual Enterprise bridge. It reads
one bounded provisioning JSON document on stdin. It neither enrolls a device nor
creates an account, directories, trust material, launchd jobs or network state.
No arbitrary home, output path or replacement flag is accepted. This is an
internal installer dependency; no complete Mac installer is qualified.

The future trusted installer must already provide the fixed edition's protected
runtime.json, root-private installation and empty registration directories under
/Library/Application Support/Milvago/<edition>. The runtime service UID must match
the real fixed service account and group; the machine UUID is observed natively.
These prerequisites are not manufactured from the document. Genuine artifact,
release reservation, signing, account/runtime production and native qualification
remain separate gates.

Input is at most16KiB. Stdin waiting uses a30s poll budget and refuses a terminal;
blocked filesystem syscalls and native account lookups still require the
installer's independent process supervisor. Owned raw and canonical buffers and
the provision's token use zeroizing storage. Errors and stdout never echo the
input, token, URL or offending field value.

The native entry captures its operation budget before stdin, NSS and machine
observation. The context accepts that original budget instead of starting a new
clock after those reads. Its default ceiling is 45 seconds; an initial installer
can pass a shorter ceiling without granting any extra authority. Future starts,
zero ceilings, ceilings above 45 seconds and already expired budgets are refused.
The stdin deadline remains at most 30 seconds from that same start. Context and
freshness checks run again after closing the retained handles.

Pure time/freshness leases guard creation of enrollment.lock, the pending file's
creation and write, and the exclusive final rename, including after pathname
lookups. An expired budget can leave the exact effects of an earlier successful
step; the importer does not recreate, overwrite or clean such state on failure.

The closed InstallerProvision schema refuses duplicate/unknown fields, wrong
scalar types, wrong edition/platform/version, malformed trust anchors/tokens,
reserved profile UUIDs and expired data. New import requires the exact current
package version, canonical three-u16 syntax and HTTPS including loopback. Both
Ed25519 keys and the32-byte bootstrap token require canonical encoding. Canonical
stored JSON is at most4KiB, matching the existing private record writer bound.
Stored-identity validation for an already enrolled device is not widened or reset.

The importer retains the fixed directories, runtime record and a
nonblocking enrollment.lock. Registration must be completely empty. Enrollment
intent, anchors, handoff and service-state markers refuse. Runtime, account,
machine, directory identity, lock, markers and expiry are rechecked around staged
publication, after native observation and before success. An import cannot
replace a different final document, discard foreign/partial staging or recover
an already started enrollment automatically.

Publication first creates a private0600 .provision.pending file exclusively,
verifies and synchronizes it, then renames exclusively to provision.json and
synchronizes/rechecks the final identity. A complete identical pending capture
may resume; a matching final capture is an idempotent retry only without a second
staged entry. No success is reported before the retained leaf, directory and
lock handles are consumed and freshness is checked again. There is no deletion
rollback. A failure after publication can leave the final document committed;
the generic reconciliation error must never be treated as proof of no writes.

The standalone import leaves enrollment to a later command. The internal
`bootstrap-macos-installation` coordinator calls these same import and enrollment
producers under retained locks. The importer itself never rewrites an enrolled
credential, encrypted Store or policy state. Complete payload installation,
update/uninstall/MDM transactions and signed bundle integration remain unfinished.

Portable tests exercise real isolated Linux root/cap0 filesystem operations,
input/schema boundaries, per-phase identity/expiry guards, links/FIFOs/modes,
locks, publication interrupts and checked retries. They do not qualify Darwin
ACLs, APFS durability/power failure, real account lookups, native CLI behavior or
installed agent protection. The fault hooks model specific operation boundaries;
they do not reproduce every device error or implicit temporary-descriptor close
inside inherited validators. Review and testing do not guarantee absence of all
vulnerabilities.

The scoped inherited-budget campaign passed 222 Rust executions and nine entry
compilation graphs over 19 current profiles: provision 30, enrollment 30, Unix 21,
bootstrap compatibility 21 and TLS 9 per edition. Ten new cases cover admission,
post-observation expiry, exact staged-state preservation, actual state-file
creation/replacement and a refused POST with zero fixture connections. The
existing helper retains its eight-second request behavior; Root requests can
only shorten it. These are Linux fixtures and cross-platform checks, with
native qualification and the complete initial installer still open.


Native service-account validation now also applies the
[read-only local disabled profile](../../macos-account-observer/README.md),
after NSS matching. Existing accounts without that exact profile refuse; the
importer never repairs or disables them. Record creation ownership, credential
absence and continuity between commands/restarts remain separate requirements.
Within one invocation, the first observed local user/group GUIDs are retained in
the private Account value and compared by every import, enrollment, anchor and
handoff guard. A changed GUID refuses even when UID/GID are unchanged. A change
that is reversed between observations, or recreation with copied GUIDs, is not
detected by this check; a future ownership-bound creation journal is still needed.
