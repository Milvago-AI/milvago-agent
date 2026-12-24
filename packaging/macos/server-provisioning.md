# Mac release authorization and provisioning (internal)

This source contract is implemented in the isolated server dev checkouts. It is
not a supported installation recipe or evidence of a signed, installable Mac
package. The signed source producer, full installer and native qualification
remain required. Existing generic Mac download and updater admission stay closed.

The Linux server reads two flat files from `MILVAGO_INSTALLER_DIRECTORY`:
`<edition>-macos-<version>-source.json` and
`milvago-<edition>-<version>-macos.pkg`. Edition is `community` or `commercial`.
Version is exactly three canonical unsigned16 components, at most65535 each.
Historical versions have their own names; no current/latest fallback is used.
Other server OS builds refuse this source reader rather than weakening its file
checks. No dependency or signing key is obtained from a client request.

The index is an exact two-field JSON object, `payload` and `signature`, both
canonical padded standard base64. Sign the bytes
`milvago.macos-installer-source.v1` followed by one NUL byte and the exact raw
payload bytes with the existing Ed25519 release/update signing key. The server
uses its configured update public key. A normal update signature over bare
payload bytes is not this authorization. Unknown or duplicate keys, alternative
field-name case, wrong types, extra JSON documents and noncanonical base64 are
refused. The envelope is at most32KiB and the decoded payload at most8KiB.

The payload has exactly ten fields:

- `schema`: integer1; `kind`: `macos-installer-source`.
- `edition`: the compiled server edition; `platform`: `macos`.
- `version`: the exact selected version; `format`: `pkg`.
- `artifact`: the derived package filename above, with no caller path.
- `sha256`: lowercase64-digit SHA256 of the entire package.
- `size`: integer from1 through256MiB.
- `expires_at`: a future JSON timestamp.

This signature authorizes specific release bytes. It does not verify Apple code
signatures, Team membership, notarization, architecture coverage, source/binary
correspondence or installation behavior. The real release producer must verify
those before signing this index, enforce edition/version uniqueness, and retain
the complete frozen release provenance. A different signed digest under the same
version does not become a globally unique release merely because this reader
accepts its signature. A request selects both version and digest to prevent
silent replacement of the selected package.

The reader opens the configured directory and flat leaves with Linux no-follow,
nonblocking and close-on-exec flags, retains descriptors, requires regular
single-link files without group/other write, and checks inode/metadata/name
stability. The package is hashed in64KiB blocks without a digest cache. Two global
slots and one per person are nonblocking; the request has a30-second context.
Context checks do not forcibly interrupt a blocked filesystem syscall or qualify
hardware/storage behavior. No archive is extracted or executable launched.

`POST /api/installer/macos/provision` requires the existing interactive session,
CSRF and `permInstallersManage` admission, individual privacy and fresh MFA. Its
exact JSON body is `{ "version": "<selected>", "sha256": "<selected digest>" }`,
at most2048 bytes with JSON media type. There is no organization, token, key,
Team or path override. Source absence or mismatch returns503 before deployment
key read/decryption. MFA is checked again after hashing; organization and actor
come exclusively from the session.

The effective server origin must be HTTPS, including loopback, and at most2048
bytes. The existing public-URL resolver may fall back to configured APP_URL for
an invalid stored override; that effective origin is checked. A changed origin
between the preflight read and returned provision is refused. The deployment
key, organization policy key and update key use the existing provision helper.
The bootstrap token must be canonical base64url32 bytes.

The returned DTO is the existing InstallerProvision with platform `macos`, exact
selected version and expiry capped by this source authorization. Audit and
successful commit precede any secret response. Source identities/freshness are
checked again after commit, files are explicitly closed, and time is checked
again before headers. JSON including its newline is at most16KiB; headers use a
fixed filename, `no-store, private`, `nosniff`, selected version and digest. An
expiry limits pending provisioning; it does not delete a credential already
enrolled by the separate Root phase.

The generic package stays identical between organizations. The secret provision
must be delivered separately to the Root-private installation path by the future
installer/MDM coordinator; it is never inserted into or used to re-sign a package.
The offline tests use benign synthetic package bytes and real release-key
signatures, plus bounded file mutations and transaction stubs. They do not prove
PostgreSQL MFA timestamps/RLS/commit/revocation, full cookie/CSRF flow, Apple trust,
package manufacture, native installation, update or uninstall.


The returned organization JSON has a separate
[Root-private import consumer](provision-import.md). The zero-argument Mac CLI
accepts bounded stdin and publishes only fresh private provision.json under the
fixed verified context. It does not install the package, create runtime/account
state, connect to the server or replace an already enrolled identity. End-to-end
signed package, real DB/MFA session and native install qualification are still
required.
