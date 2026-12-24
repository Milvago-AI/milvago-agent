# Fresh upstream-authority intake (internal)

The Root-only `import-macos-upstreams` command accepts no arguments. It receives
one JSON document on stdin and publishes the private input used by
[the TLS issuer](tls-issuance.md). It does not modify the system trust store,
Keychain, proxy settings, service accounts or running services.

The closed request has `schema` (1), compiled `edition` and `release`, the actual
64-character lowercase `installation` digest, and `roots`: canonical standard
base64 DER certificates. No paths, PEM, private keys, approval flags, system-store
fallback or best-effort subset are accepted. The deployment controller must
obtain the digest from the real enrolled binding; this phase does not provide a
complete installer UI or an installation-context export command.

Input is at most 2 MiB. There must be 1–256 distinct certificates, each at most
16 KiB, with a 1 MiB combined DER bound. Certificates must be currently valid,
carry CA/basic constraints and certificate-signing usage, have a recognized key
and be accepted individually by `RootCertStore::add`. Trailing DER objects,
noncanonical base64, duplicate/unknown JSON fields and non-text values refuse.
This validates explicitly selected trust anchors; it does not prove an external
chain, revocation status, system approval or the administrator's trust decision.
The [rustls documentation](https://docs.rs/rustls/latest/rustls/struct.RootCertStore.html#method.add)
identifies this API's single-certificate parsing behavior; all-or-nothing
publication is implemented by the surrounding code.

The operation loads the actual encrypted enrolled Root state, matching public
and private anchors, runtime bootstrap, machine and account record GUIDs. Current
Mac `VerifiedInputs` determine the installation binding. Identity, original source
records and input validity are checked throughout publication. The imported
manifest and indexed filenames are generated locally, never selected by stdin.
Provisioning trust supplies no application identity, flow permission or send permit.

A durable Root-private `tls-upstream.intent.json` precedes all material writes.
Any existing intent, final/staged upstream directory, issuance/import state or
installed TLS destination refuses without adoption, overwrite, reset or retry.
All writes go into a new Root0700 `.tls-upstream.pending`, with Root0600 leaves.
The actual reader revalidates the staged data. A synchronized
`upstream-publication.json` commits source, material, intent hash and directory
identity inside that stage. Material writers close explicitly; then the actual
reader checks bytes and CA validity again after the final observation callback.

One exclusive rename publishes the entire directory as `installation/tls-upstream`.
There is no separately published partial manifest/completion pair. macOS uses the
existing descriptor-relative `renameatx_np`/`RENAME_EXCL` helper (see the
[Apple declarations](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/stdio.h));
portable fixtures use Linux `RENAME_NOREPLACE`. These declarations and tests do
not qualify APFS durability or power-loss behavior. Once rename is attempted,
errors retain state for reconciliation. A lost final acknowledgement can leave a
complete directory that the issuer independently validates; repeating intake is
still refused. No stored JSON is an execution or signing capability.

The existing manually supplied private directory format remains readable.
Neither that reader nor this input command grants permission to manufacture,
sign or install a genuine Agent. System-trust deployment/removal, automatic leaf
renewal, rotation and the coordinated installer/update/uninstall remain separate.

Stdin waiting has a 30-second deadline. The subsequent Root Source publication
budget is a separate 30 seconds, checked through final closes. These are not a
single 30-second CLI limit; blocked filesystem/native calls still need external
process supervision. Portable tests use synthetic identities in isolated scratch;
no native account observation, signed CLI/Provider, Keychain/MDM, APFS recovery or
macOS/client matrix is qualified. Public macOS/Safari support remains unavailable.
