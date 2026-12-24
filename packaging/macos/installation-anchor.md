# Native installation anchor

The application proxy reads `/Library/Application Support/Milvago/<edition>/anchor.json`
through the fixed root-owned directory. The macOS document is distinct from a
Windows browser-cache pin and from the flat Linux installation binding. It has
exactly `schema: 1`, `platform: "macos"` and an `enrollment` object containing the
eight shared fields: `version`, `edition`, `installation_id`, `agent_uid`,
`agent_gid`, `device_id`, `origin` and `organization_anchor`. No local browser
signing key, bearer credential or encrypted-state key belongs in this file.

The reader verifies the complete document, canonical identities and origin,
real/effective/saved UID and GID, and the actual platform UUID. It reads the
existing private Store files, authenticates their ciphertext and the complete
signed policy/catalogue, and retains the original durable authorization floors.
It never creates an installation, initializes a missing store, or repairs its
permissions. A former browser-pin document or floor is refused; no fallback or
automatic floor deletion migrates it.

The Mac installation, authority and source digests use separate versioned domains.
The flat Linux serialization and all Linux/Windows digest domains are preserved.
The Mac source guard retains the root and state directory objects and checks their
identity, the complete anchor, account and machine around persistence and until
publication. This detects replaced directories even when their files look the
same. These checks do not freeze the filesystem atomically: an installer must
quiesce consumers before changing the installed tree.

The `publish-macos-anchor` Root command derives an anchor from a
root-protected provisioning record and genuine enrollment, or compares existing
state with an already established root anchor. Service-owned State or a JSON
document alone cannot create that trust. The publisher must persist the random
installation UUID before first publication, retain it on an identical retry,
refuse a lost private record when a public anchor exists, and use an explicit
transaction for an account, machine, organization or installation change.

Portable tests exercise the actual encrypted Store, signed documents, retained
floors, identity checks and directory replacement. Linux test-only observations
do not qualify Darwin's process API, IOKit, APFS, account setup, launchd, genuine
enrollment or a signed installation. No installable package follows from them.
