# Fresh placement of service executables

This is an internal contract. Complete installation and native macOS
qualification remain incomplete; it is not a supported installation recipe.

`install-macos-service-binaries` is a supervised Root operation with no arguments
or stdin, wired into the Community endpoint, Enterprise endpoint and actual
Enterprise Bridge. An enrolled Source and the service account must already
exist. It installs only the two fixed executables required by the service jobs.
No process, launchd job, proxy, account or trust entry is started or changed by
this operation. Genuine manufacture and installation still require the unique
release reservation and full source/browser/identity freeze in release-locale.md.

The package must have provided two nonexecutable regular single-link files in
the fixed `installation/binary-source` directory. Installation and source
directories are Root0:GID0/0700; input files are Root0:GID0/0600,33..128MiB, with
protected no-follow ancestors and deny-only ACLs. No caller path, binary name,
observed checksum or native-success boolean is accepted. Incoming files are
preserved, including after success or interrupted output.

Expected edition, Team, release, source, architecture set, byte count, full SHA
and preferred strong CDHashes come from the complete retained signed release.
Its key must match provisioning and differ from the policy key. Initial Root
selection of this key is not independent authentication of Milvago.

Unlike observation of already installed code, fresh placement requires a still
valid release authorization throughout the operation. Its current UTC expiry is
mapped to a monotonic bound separately from the original pre-observation30-second
ceiling. Current signed policy is also required; neither historical release
provenance nor an old complete receipt renews either authorization.

The distinct `BinarySourceObservation` authenticates the private input's bytes,
embedded Mach-O signatures, exact architectures, Apple Developer ID/Team/role,
secured Info source/release, entitlements and local offline certificate trust.
Preferred strong CDHashes and explicit runtime/library-validation flags must
match. It cannot convert into an installed, factory, signer, live-process or
execution observation. Existing factory read-only APFS/nonroot0600 and installed
Root0755 contracts remain unchanged.

Before any intention, retained protected input descriptors are hashed and
inspected natively. A durable exclusive private intention then binds invocation
and complete source. Each input is streamed in64KiB chunks into a private
`.bin.pending` directory. The copied digest must match the signed expectation.
Writers synchronize and close before any directory publication; readonly
descriptors retain the exact two files. Closed bounded directory inventories
refuse every third file, including a symlink. Names, metadata, ACLs, inode
identities and full hashes are rechecked after the last observer.

After all slow observer and filesystem work, a pure release/policy/original-time
check immediately precedes the exclusive directory rename to `bin`, still700.
A second pure lease precedes changing that renamed directory to0755. The stage
never becomes public under its temporary name; interruption between rename and
chmod preserves a private700 bin for reconciliation. The two executables appear
together; there is no overwrite or adoption. Root0:GID0/0755 directory and files
remain protected. The actual installed observer and full-byte
checks run again before `installation/service-binaries.complete.json` is written.
The private completion binds intention digest and actual directory/file identities.
All guards and checked closes must succeed before acknowledgement. The existing
job preparer and discovery publisher independently recheck the installed code.

Existing intention, completion, stage or bin is preserved and refused, even when
apparently identical. Errors can leave private staging or complete public code;
an acknowledgement error can leave a complete private record. There is no retry,
cleanup, rollback or inference of absence from an error. Coordinated recovery,
upgrades and uninstall remain required.

The new operation alone has a128MiB file-size ceiling to cover the existing
artifact type. Older operations retain64MiB. Neither ceiling raises a tighter
inherited soft/hard limit. The installer checks actual file-size allowance before
its intention. Existing1024-FD minimum, CPU30, core0,40-second supervisor and
45-second fallback remain; native Root memory/process and uninterruptible kernel
calls have no absolute cancellation bound.

Root and serialized installation remain trusted; writable files can change after
observation and Apple APIs reopen names. Offline trust is not fresh revocation,
historical timestamp validation or notarization. Portable fixtures substitute
native inspection explicitly and copy dummy bytes that are never run as Agents.
No positive Apple signing, native installation/APFS/ACL/power-loss, full account/
artifact/other-bundle lifecycle or hardware/OS matrix is established by them.
Scoped clean reviews cannot guarantee the absence of every vulnerability.


Scoped validation of this source:816 Rust cases over31 fresh profiles, comprising
408 core cases (204 per edition:17 new installation cases,17 discovery-publication
regressions,22 prepared-job cases,14 layout cases,15 TLS-profile cases,one
actual-service parent and118 ordinary cases) and408 identity-library cases
(204 per edition, with four new private-source cases). The120 CLI-process checks
are separate from Rust;70 Python plan cases and13 actual-entry compile graphs
also pass. The actual-service parent covers14 scenarios per edition and consumes
the real new placement producer through the job/discovery chain. Native inspection
is explicitly substituted only in those dummy-file fixtures, never in production.

The first17-case Community receipt preceded the final private700 visibility and
real-expiry oracle strengthening and selected README update. It is retained under
its original source and excluded from816. All32 owned IDs (31 primary and that
one preliminary) are absent. Root filesystem tests retain CHOWN alone; actual
service children have their dedicated UID/GID, empty groups and E/P/I/A0 within
the offline Linux sandbox. The worker-limit probe checks exact inherited min
bounds, including the new128MiB ceiling and tighter4096-byte ceiling. Cross-checks
use SDK26.5/min15 for Mac ARM/Intel and Windows/Linux; they do not qualify native
Apple signatures, launchd, filesystem durability, runtime credentials or a real
Agent release. No host/VM code, account, job, proxy, CA or trust was installed.
