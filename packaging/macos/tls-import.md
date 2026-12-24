# Fresh application-proxy TLS import (internal)

The macOS proxy build has a Root-only `import-macos-tls` entry point with no
arguments. It consumes the fixed edition installation's private `tls-source`
directory after root enrollment and matching public/private anchor publication.
It requires the existing runtime bootstrap binding, machine identity, UID/GID
and both persistent account record GUIDs. It does not create these prerequisites.

The [current TLS policy snapshot](tls-policy.md) can refresh signed documents
without rewriting the original Root registration or invalidating its issuer
source stamp. Import still requires fresh current policy and matching material;
policy refresh does not replace an existing TLS generation or reset its journals.

The source contains `tls.json`, `local-ca.der`, indexed `upstream-N.der`,
`leaf-N-M.der` chains and `leaf-N.pk8` per-host keys. All source files are
Root-owned, private, regular, single-link files; the directory is Root-private.
Names and counts come from the closed TLS document, never from supplied paths.
The document binds edition, compiled release, service UID and the actual
installation digest derived from the enrolled anchor. Existing per-file limits,
32 identities, 256 upstream anchors and a 4 MiB total capture bound apply.

The importer captures the exact bytes in memory, verifies every host's exact
SAN/purpose/dates/chain/key pair and upstream trust separation, then writes those
same bytes. A key matching any known CA in the entire capture is rejected,
including intermediates disclosed only by another host's chain. Key identity
uses canonical RSA modulus/exponent, recognized uncompressed NIST EC points or
Ed25519. Other key forms fail closed. The normal reader also rejects reuse of
known CA keys in its selected path and upstream anchors.

This covers disclosed CA keys, not undisclosed external CA relationships. There
is no CA-key filename, CA generation, Keychain operation or system trust change.
Fresh issuance is provided by the separate Root issuer; explicit manual/MDM
trust deployment remains installer work. Apple's [certificate payload documentation](https://support.apple.com/guide/deployment/certificates-payload-settings-dep91d2eb26/1/web/1.0)
describes that separate device-management surface. Chain validation uses the
pinned rustls [WebPkiServerVerifier](https://docs.rs/rustls/latest/rustls/client/struct.WebPkiServerVerifier.html).

The separate [fresh Root issuer](tls-issuance.md) can now produce these inputs
from qualified native provisioning targets. If its markers exist, the importer
also requires and retains matching completion/source/issuer identities and hashes;
partial issuance cannot advance to key delegation. That check is source
consistency, not an execution or signing permission recreated from its records.

With the existing nonblocking enrollment lock held, a synchronized private intent
commits the installation source, complete material commitment and account IDs
before staging or delegation. The unpublished Root-owned generation contains
`certificates/` (Root 0755, public files 0644), `keys/` (service UID/GID 0700,
leaf keys 0600) and `generation.json` (Root 0644). The source remains Root-private.
Key files transfer while their directory is still Root-private. The service can
modify its delegated key bytes; the public configuration hashes and TLS key-pair
checks constrain what the reader accepts.

The canonical schema2 generation receipt binds the configuration hash, complete
material commitment, account IDs, intent hash and all three directory identities.
It is synchronized inside the unpublished generation before ONE exclusive rename
to `proxy-tls`. Public bytes are re-read after the final source observation and
all material writers are explicitly closed before publication. No independent
key-directory rename remains. Nothing replaces an existing destination.

The service retains this generation's descriptor and opens both child directories
relative to it. A Root replacement of the top-level name cannot redirect a read
already holding the old generation. Receipt, directory IDs, actual key GID and
configuration hash are checked around loading; the existing TLS validator still
checks host, installation, UID, release, CA/leaf/key and separate upstream trust.
There is no fallback to a split layout, pending path, symlink or supplied path.
This is the unreleased Mac layout: old split fixtures are refused, not migrated.

The private import completion copies the exact inner receipt after publication.
The profile exporter requires both to match and checks the actual parent/public/
key-directory identities. The inner receipt describes a complete data snapshot;
it is not proof of installer completion, OS trust, approval, activation or
successful execution recreated from JSON. A lost acknowledgement before private
completion can leave complete data visible but still refuse profile export.

Existing final/staged directories or journal entries refuse a new operation;
even an identical completed request is not an implicit update. An interrupted
operation retains its intent, stages and delegated keys for explicit installer
reconciliation. No rollback, adoption, deletion or credential reset is attempted.
The Root-private input is retained too. Atomic replacement, missed-expiry recovery,
revocation, garbage collection and scheduled renewal remain lifecycle work;
this initial generation layout is their prerequisite, not their implementation.

Machine/account/source guards and a 30-second budget are checked between steps.
They cannot cancel blocked native directory or filesystem calls. Linux fixtures
use synthetic PKI/identities with CAP_CHOWN alone and no DAC bypass, external
network or host writes. They do not qualify native OpenDirectory, APFS barriers,
power loss, Keychain/MDM trust, launchd, signed packages or the macOS OS matrix.
This source phase does not make the macOS product available or activate its
application proxy, Safari extension or browser detection.
