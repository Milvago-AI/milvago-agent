# Signed-data intake and TLS maintenance (internal)

This source connects the real service refresh path, Root signed-policy verifier
and installed same-CA renewal. It does not install/load a launchd job, create an
account, modify system trust or establish native macOS support. The separate
service plan remains unverified and non-installable.

`prepare-macos-tls-maintenance` takes no arguments or stdin. Under a fresh enrolled
Source it prepares the fixed `tls-policy.request.json` below the Root-protected
edition directory. The regular single-link file remains UID0, uses the actual
observed service primary GID and mode `0620`: Root can read/write; the service
can only write. The Root parent prevents service rename/unlink. The specialized
protected-file opener accepts this single name only; ordinary protected-file
checks continue to refuse group write. ACL/type/owner/GID/mode/link/size checks
surround access. No caller-supplied path is accepted.

The coordinated `prepare-macos-installation` also creates the inlet, including
when native TLS scope is empty. Its schema 3 completion binds the two original
maintenance records. The separate discovery publication reopens those records,
checks the inlet identity and runs the service-identity write-open check before
publishing either job. The check leaves inlet contents intact.

Preparation creates an exclusive Root600 stage, records its real Node plus
original source/edition/release/UID/GID binding in a durable Root-private intent,
publishes exclusively, then grants the group write bit. A separate private
completion witnesses the exact object. The runtime intention already binds both
native account GUIDs. Matching context and Node allow explicit post-intent data
reconciliation; foreign objects, changed metadata/links, malformed records and
unclaimed orphan stages are preserved and refused. After delegation the file
may contain service data: no recovery branch assumes it is still empty. A crash
before an authoritative intent or during an authoritative record write can
require operator reconciliation; no blind deletion or adoption is attempted.

After polling installed proxy state, the service loads its genuine installed
source and exports only the two signed envelopes and their data binding. It
copies the bytes, retains the source guard and drops Store/Owner locks before
synchronizing the inlet. Its nonroot real/effective UID/GID and production saved
identity checks remain required. It opens write-only without `O_TRUNC`, obtains
a nonblocking exclusive flock, checks the named object, then truncates to zero,
writes and synchronizes. A busy lock preserves the previous bytes. Truncation
must precede the overwrite: otherwise a crash can splice independently valid
new policy and old catalogue envelopes. A partial prefix is refused by Root;
the next full service write can repair it. The small process-local metadata and
digest cache avoids rewriting an unchanged request; it grants no authority.

`maintain-macos-tls` also takes no arguments or stdin and runs through the Root
supervisor. It loads the immutable Identity even when the old policy expired,
checks the preparation records, copies at most 2 MiB under a shared try-lock and
closes that lock before long operations. The existing Root verifier checks
canonical shape, compiled release, installation/edition, signatures, recipient,
dates, engine and independent policy/catalogue anti-rollback floors. It publishes
only current signed data. Neither inlet ownership, a Node nor a completion
authorizes a policy, key, flow or executable.

The same Identity, open descriptors, enrollment/state locks and original start
time survive the refresh. A fresh Current snapshot is loaded from that identity,
then the actual installed renewal transaction runs. Global UTC/monotonic policy
and TLS deadlines remain checked through final closures and acknowledgement;
no second thirty-second allowance is created. Data refresh may have succeeded
even if renewal later refuses; there is no automatic rollback of published data.
Same-CA renewal keeps original issuer/archive/enrollment custody and refuses
scope changes or a CA requiring rotation.
An authenticated empty scope allows a policy refresh with no renewal when TLS
material, trust exports and renewal records are absent. Unsettled TLS objects
cause the maintenance command to require reconciliation after the policy refresh.

The service plan describes a separate Root/wheel maintenance job with the fixed
edition executable, `RunAtLoad`, `StartInterval=60`, `ThrottleInterval=60`, fixed
`/dev/null` streams and no sockets, Mach services, WatchPaths or resource-limit
keys. Renewal/maintenance accept an inherited descriptor limit of at least 256,
without raising it or changing global kernel limits. Public writers are closed
after synchronization and checked again by retained metadata and exact bytes.
Manual import keeps its separate 1024-descriptor requirement. Rendering this
plan does not apply it or prove wake/reboot/launchd behavior. See Apple's
[job documentation](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)
and [timed jobs](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/ScheduledJobs.html).

The 2 MiB check bounds accepted reads and the cooperative writer; it is not an
OS file-size or disk ceiling against a compromised group member. Such a writer
can corrupt the inlet or hold its lock and defer maintenance. Root fails closed
and preserves authoritative state. Native ACL/flock/APFS/durability and syscall
blocking remain unqualified; a postcheck cannot undo an already published
generation or revoke an open FD/TLS configuration. CA rotation, cross-release
migration, complete account/layout/install/update/uninstall/MDM delivery, genuine
signed/notarized artifacts and the hardware/OS matrix remain required. Focused
reviews and bounded tests do not guarantee an absence of vulnerabilities.

The final scoped pass validates 310 Rust cases (155 per edition), 70 Python
service-plan cases and nine real entry compile graphs: six Mac ARM/Intel,
two Windows and one Linux. The maximum maintenance case uses 256 upstreams
under an unchanged soft descriptor limit of 256. A separate caps193 qualification
parent drops its child to actual service UID/GID, with no supplementary groups
or effective/permitted/inheritable/ambient capabilities. It verifies write-only
access, busy-lock preservation, interrupted-prefix rejection/repair and the real
Root renewal plus production TLS reader. Ordinary Root maintenance cases use
CHOWN alone. Native service/source observations remain separately unqualified.

Three negative oracles remove only the writer truncation, retain the old public
writer FDs, or rearm the original Identity clock. They produce the corresponding
single expected failures. Complete same-length frames and their signed hybrid
are positively checked before the interruption case, so expiry/floor failures
cannot masquerade as rejection of a partial frame. Approved source is restored
byte-for-byte after actual target termination/removal/absence, before final
validation. Focused security counterpasses found no concrete open code defect
in this scope; this does not establish complete coverage or native support.
