# macOS host process and TCP listener observations

The signed discovery policy's host opt-in selects the macOS host metadata
client in actual acquire, with a dedicated authenticated Root worker. It never reads argv, environment, prompts, process memory or homes, and
never launches, signals or changes a detected process. Interpreter entry-point
recognition beyond the executable basename remains outside this adapter.

A bounded KERN_PROC_ALL snapshot rejects partial/truncated results. Each page
attempts at most128 sorted PIDs; the persisted non-authorizing cursor advances
across denied or changed records. The real pass merge preserves that cursor
without replacing freshly checked identity/policy metadata. The adapter samples
BSD start time, PID, effective/real/saved UID/GID and executable path before and
after descriptor observation. Only the basename is projected as HostProcess /
Executable. Paths are transient coherence data, not transmitted fact values.

Only TCP LISTEN sockets with a nonzero instance generation are admitted. FD and
process samples are checked again before association. Shared file descriptions
and SO_REUSEPORT sockets never select one exclusive process. Results also merge
by the actual probe destination, including wildcard-to-loopback normalization;
conflicting owners remain unknown. These are observations, not code-signing,
vendor identity, execution grants or exclusive network-flow custody.

Native result sizes and counts are exact. Limits:16384 process-table records,
4097 descriptor-table records,128 attempted processes/page,2048 listener records,
4096 path bytes,512 interface-address records and the existing3s host budget.
IPv6 link-local address zones are corroborated against current interface
addresses/indexes; the multicast-interface field is not used as a local scope.
The actual Listener-to-Target conversion preserves non-wildcard SocketAddr,
including its scope. The shared production HTTP collector now connects directly
to that admitted SocketAddr, retaining its zone through the real TCP call. The
Host header omits the zone; Rustls verifies the IP SAN, chain and validity without
a DNS alias or permissive verifier. Public and installed system roots are used;
SSL_CERT_FILE / SSL_CERT_DIR overrides are refused. No environment proxy,
redirect, cookie, credential or DNS lookup changes the destination.

Only fixed-path GETs are issued. HTTP/1 heads and bodies remain bounded, with a
64KiB body cap and the inherited parent deadline; individual IO is capped at2s.
An observed head remains sticky when a body is refused. Cancellation discards
the result, and the owned Hyper driver is aborted and awaited on every exit.
The Linux isolated-loopback namespace fixture exercises real link-local HTTP
and TLS; its sole NET_ADMIN capability is a test permission, never an installed
agent privilege. This fixture and cross-checks do not qualify native Mac routing,
interface reuse, system trust, cancellation, VPNs or inter-account visibility.

The source path now requests process/listener observations from a dedicated
Root worker. It authenticates the installed managed service and signed host
consent before scanning. Actual all-user visibility, permissions and connection
attribution still need native qualification; coverage is never complete.
Installed application inventory and HTTP stay in the unprivileged service.

Apple explicitly reserves the ability to change libproc SPI without notice:
https://developer.apple.com/forums/thread/837541
The native adapter uses the pinned SDK's declarations, no manually recreated
Darwin kernel layouts. Portable C fixtures model syscall results, not the Darwin
ABI. Rust model tests and cross-compilation cannot qualify real permissions,
SPI behavior, APFS, operating-system versions or a signed installed agent.
Kernel calls remain non-preemptible by userspace deadline checks. No full plan
completion or absolute absence-of-vulnerabilities guarantee follows from this lot.

The existing supervised Root worker now has a private service-authentication
step, with an opaque ServicePeer separate from a lifecycle Caller. Native checks
bind the selected Agent code, installed real/effective service UID and original
Root parent. Current installation, account, machine, boot, peer, retirement and
original journal checks precede a nonce/request-bound private observation. It
cannot become an App response, lifecycle grant or metadata permission.

The coordinator now declares a third, separate host-discovery Mach service and
runs its metadata pump independently of App retirement/readiness. It verifies
the service before accepting the private request. Every public and private
Mach receive remains exactly a header plus kernel audit trailer; bounded data
is carried as header words. The inherited worker socket is separately bounded
at512KiB and does not widen the8192-byte preflight channel. The request limit is
384KiB and the response limit512KiB, with nonce/request binding and exact EOF.

A local priority gate closes new metadata admissions and waits for the owned
worker to finish and be reaped before App/readiness starts. It does not kill a
quota transaction merely to prioritize another request. Uncertain cleanup
poisons the gate. The5s priority wait may expire correctly; it does not prove
that all OS tasks/providers/configurations are drained.

Root startup now initializes an encrypted discovery quota ledger before staging
the coordinator plist. Intent/Prepared schema2 preserves one initUUID and exact
initial ciphertext across retries. A Root600/GID0 marker binds the original
intent and ciphertext; publication retains that marker's original descriptor.
Every relevant callback, including the final publisher callback, must leave no
pending quota stage. Initialized missing/corrupt state and unknown files are
refused without reset. Legacy schema1 records are preserved and refused, with
explicit upgrade/migration still required. This initialization step does not
enable metadata scans or IPC.


The actual supervised host-discovery worker now calls Published::with_host_quota
before its process/listener scan. It keeps the existing installation and
non-retiring lifecycle originals. A separate Root600 encrypted REQUEST is
synced before verifying its signed discovery envelope; only an explicitly
signed host opt-in can reserve a host scan. Disabled policies still advance
revision floors. UTC and same-boot continuous intervals, with canonical run
UUIDs, survive restarts without relying on a mutable service cache or PID.

A successor is durably staged before replacing Current and before the immediate
scanner callback. Recovery projects the exact historical request, confirms
Current and its parent are durable, then consumes that request without scanning,
even if the new caller presents a fresh run. Corrupt, partial, missing or foreign
records are preserved/refused, never reset or silently adopted. A private opaque
outcome retains the original caller deadline and local continuous/monotonic/
policy/scan windows across all outer closes. Its final clock check invokes no
host/peer observer or filesystem read. Delivery carries the original boot,
raw deadline and signed UTC expiry through the worker and coordinator; the
client checks them after its final acknowledgement. Encoding, writes and all
outer closes remain under the original pre-payload request cap.

The isolated tests cover actual encryption, signatures, filesystem transactions,
interrupted recovery, tampering, original inode replacement, exact-inode fsync
failure and post-close expiration. The copied-source negative fixture removes
real guards and requires five exact assertion failures. These tests and six Mac
consumer compile graphs establish source wiring, not native runtime permission,
performance or a signed installable agent. The separate integrated broker
counterfactual removes four guards and must produce four exact assertion
failures. Both generator suites also compare the three declared services.

Existing coordinator records for the former service list require an explicit
upgrade. They are not rewritten or given a fresh quota by an ordinary request.
Fresh installation source wiring does not complete update/uninstall/recovery.
The source references for Mach framing and right dispositions are Apple's
message.h and libsyscall mach_msg.c:
https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/mach/message.h
https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/libsyscall/mach/mach_msg.c
