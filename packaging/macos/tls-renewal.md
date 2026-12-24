# Managed TLS renewal (internal, under qualification)

The source wires `renew-macos-tls` through the supervised Root operation table
and the real Community endpoint, Enterprise endpoint and Bridge dispatches. It
takes no arguments or stdin. Archive verification, new leaf preparation,
whole-generation replacement, bounded retired cleanup and data reconciliation
pass scoped source and portable qualification. No automatic scheduler, CA rotation
or native macOS qualification is complete. `issue-macos-tls` remains fresh-only.

`Archive` captures the original fixed TLS document, declared certificates and
leaf keys under the existing per-file, 32-host, 256-root and 4 MiB total limits.
All hashes and the exact complete material commitment must match. Old key buffers
are zeroized, including hash-error paths. The result retains public CA, host and
upstream data; it cannot become a live `Material` or `VerifiedImport`. Old leaf
expiry is allowed only in this historical byte witness. The live import validator
continues to reject expired chains at the real current time.

`ManagedIssuer` retains the real Root-private canonical issuance intent and
completion, their exact hash relationship, actual issuer/input directories and
CA/key hashes. Source stamp and UID/GID must match the values supplied from the
retained enrollment Source. The original input commitment and actual upstream
context are recaptured and rechecked before and after preparation. Records or
directory replacements, partial issuer/source stages and changed data refuse.
This proves filesystem/source consistency only; no JSON record grants execution,
flow admission or installed trust. The coordinated caller holds and rechecks current Source, anchors, native
account/machine observations and live VerifiedInputs through its publication
transaction.

Preparation requires the exact original sorted host set and upstream roots.
It preserves the exact CA DER and checks its real P-256 public key against the
retained PKCS#8 key, self-signature, canonical original Subject, usages, purpose
and DNS constraints. It never regenerates a CA. Each new leaf gets a new key and
one exact host SAN. Its dates stay inside the CA interval, with expiry at the
earlier of 30 days or CA expiry. A CA with at most one day left refuses this
same-CA preparation and requires the still-pending rotation lifecycle. The
complete new bytes must pass the existing live import validator before return.
The prepared result exports no CA private key; the Root caller publishes only
the complete new per-host material into the installed generation.

The pinned [rcgen Issuer API](https://docs.rs/rcgen/0.14.10/rcgen/struct.Issuer.html)
does not itself validate a parsed CA. Its optional parser feature is not enabled;
the implementation reuses the existing certificate predicate and independently
checks key/Subject binding before signing. No dependency change is required.

Tests include an independently verified formerly valid chain that is expired now,
actual Root records and retained-object mutations, malformed keys/documents,
foreign contexts and a real CA with ten days left. Removing the leaf expiry cap
makes the corresponding test fail. These are bounded offline Linux fixtures;
native APFS, Keychain/trust, signed Agent delivery and macOS execution remain
unqualified. Twenty-one Root cases cover repeated renewals, sixteen fault/replay
points, expiry races, canonical envelope/binding/size/key negatives and
link/foreign-state preservation. A separate bounded Linux fixture drops to the
actual service UID/GID, reads the new generation, rejects a
wrong GID and cannot read the issuer key. The earlier standalone installed-renewal
pass validated 246 Rust
cases across both editions and nine real entry compile graphs: six Mac ARM/Intel,
two Windows and one Linux. Removing only the final pre-exchange temporal check
produces the expected single failure; approved source was restored byte-for-byte
before the final pass. Focused security counterpasses found no concrete open
defect in this scope. These checks do not qualify native execution or guarantee
the absence of vulnerabilities. Public macOS/Safari
availability is unchanged; CA rotation, automatic acquisition/scheduling and the
coordinated install/update/uninstall lifecycle remain required.

The current [maintenance regression pass](tls-maintenance.md) supersedes that
source epoch with 310 Rust cases, 70 Python service-plan cases and nine compile
graphs across both editions. Neither pass qualifies native macOS execution.

The closed Root-private renewal envelope is limited to 12 MiB: at most 4 MiB of
new material and 4 MiB of previous public-only bytes, plus base64 and metadata.
Previous leaf keys and the CA key are absent. `tls-renewal-data.json` is current;
`.tls-renewal-data.pending.json` holds complete prepared data. The bounded
`.tls-renewal-data.writing.json` is disposable unpublished scratch. It can be
abandoned only with a checked current generation and no pending publication.
Foreign or malformed authoritative pending/current data is preserved and refused.

The fixed `.proxy-tls-renewal.pending` stage contains a complete certificate/key
generation and schema2 receipt before one RENAME_SWAP/RENAME_EXCHANGE with
`proxy-tls`. No non-atomic fallback exists. The receipt is itself published by
an exclusive temporary rename. Partial unpublished data resumes only for known
names, matching public prefixes or exact bytes, and permitted Root/Service
ownership. Unknown data is preserved. The exchanged old generation remains at
the stage name until bounded cleanup. Its nodes and public bytes are retained
in the new private envelope so interrupted cleanup can resume without an
unbounded journal history.

Cleanup claims only the exact old service key directory, rechecks its inode,
enumerates bounded entries and unlinks only declared regular single-link leaves
through retained descriptors. It never recursively deletes, follows links or
cleans the original issuer/source. Delegated key bytes remain service-mutable;
the normal reader verifies hashes and key pairing. Existing TLS sessions retain
in-memory configuration; a filesystem read racing cleanup may refuse. This is
not a native availability or power-loss guarantee.

The caller renews within seven days of leaf expiry. A normal successful renewal
makes an immediate repeat a synchronized no-op. UTC and monotonic deadlines cover
all declared certificates, signed inputs and the operation through final ACK. A
pure lease check follows the final filesystem/DER work immediately before the
exchange syscall. Already published expired data may be reconciled as history
and then genuinely renewed. It cannot become live from its receipt. Blocked
native calls can outlast prechecks; post-publication/final checks remain required.

Public staging closes each synchronized writer and retains its full metadata;
all public identities and bytes are checked again before publication. This keeps
the maximum 256-upstream renewal within an inherited 256-descriptor budget.
Root-only public write/retired-public cleanup loops check the original signed
lease and global deadline, plus certificate validity when staging live material.
Full source/account/archive checks remain at phase boundaries, before key-parent
delegation, exchange, commit and acknowledgement. Each known retired public file
is checked by shape and exact bytes before unlink. Historical cleanup does not
make expired certificates live. These changes avoid quadratic archive rereads;
they do not grant authority to a receipt or remove the final pre-syscall check.

The [maintenance entry](tls-maintenance.md) connects current service-exported
signed documents to this same renewal transaction under one retained Root
identity. Its periodic launchd plan still requires actual installer delivery and
native qualification. CA rotation and cross-release migration remain separate.

The profile exporter now reads live material from the actual current generation,
while retaining original issuance/import witnesses as provenance. It refuses
pending publication/cleanup. It never substitutes expired original leaves for
current material. Native host selection remains edition-specific and excludes
browsers; this work neither enables a native codec nor changes browser routing.
