# Initial Root bootstrap

`bootstrap-macos-installation` is an internal, zero-argument macOS Root worker
operation, wired to both endpoint editions and the actual Enterprise Bridge.
It composes the existing fixed-directory, disabled-account, runtime,
provision-import and enrollment producers. Success means an enrolled Root Store
with authenticated current policy and catalogue. It does not mean installed
payloads, running services, browser support or an operational Mac agent.

The input is one closed JSON object of at most 64 KiB on nonterminal stdin:

| Field | Contract |
| --- | --- |
| `schema` | Integer `1` |
| `account_request` | JSON string containing the existing account schema, UID and GID |
| `runtime_request` | JSON string containing the authenticated runtime release request, at most 16 KiB |
| `provision_request` | JSON string containing the provisioning document, at most 16 KiB before canonicalization |

The strings preserve inner duplicate-field validation by the original parsers.
Unknown fields, duplicates, nulls, object/image values and malformed inner
documents refuse. Account IDs must be administrator-reserved nonzero signed
32-bit IDs. The signed runtime must bind that UID and the provisioning update
key, distinct from the policy key. Runtime verification occurs before directory
creation. The provisioning origin requires HTTPS, including loopback. Initial
import still requires the current package version and a live deployment token.
Raw input, sensitive outer provisioning text and canonical provisioning bytes use
zeroizing buffers; errors do not echo their contents. This is not a guarantee
that every allocation inside inherited deserializers is zeroized.

The original 30-second budget starts before input, native account lookup, machine
UUID and hostname observation. The existing independent 40-second supervisor,
30-second CPU ceiling and 45-second process-group fallback remain unchanged.
Nested phases do not start new clocks. Pure leases apply immediately before
directory/account/journal changes, staged publication and HTTP send. Network
timeouts are at most eight seconds and can only shorten the remaining budget.
A blocked native or filesystem syscall is still subject to process supervision;
the leases do not cancel a syscall already in progress.

The original directory transaction, four directory descriptors and all three
directory receipts stay open. One original enrollment lock remains held across
the subsequent phases; phase-local descriptors duplicate that same locked open
file description rather than reopening and reacquiring it. Producer account,
runtime and provision witnesses are captured before their original phase closes,
then checked before and after later host observations. This follows the shared
lock semantics documented by [Apple's flock manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/flock.2.html).

Identical retries admit completed phases without recreating the account or
rewriting its GUIDs, runtime, provision or enrollment key. A runtime intent or
stage resumes through the runtime producer after requiring complete original
creator receipts. A provision stage resumes through the importer. A final
provision is compared directly before enrollment, allowing an existing key/lock
created before the enrollment intent to be reused. Pending and accepted
enrollment use the existing frozen request and durable credential rules; an
accepted credential never causes another installation POST. An expired provision
can continue only with an existing enrollment intent and the exact stored
document. The separate standalone enrollment command retains its own established
renewed-provision rules.

Missing producer receipts, changed requests, replaced inodes, foreign records,
empty/partial ambiguous journals and later installation/handoff markers refuse.
No reset, deletion rollback, ownership normalization of existing objects or
implicit account adoption is added. Earlier committed effects can survive an
error and require reconciliation. Checked successful closes do not turn every
inherited error-path or temporary-file close into an observed close.

Enrollment uses the existing Root-owned sibling configuration. This command
does not manufacture a private-CA configuration, install a CA, change system
trust or set host proxy/network state. Private-CA deployment must provide its
approved configuration through the separate delivery process. The portable
HTTPS fixture seeds a synthetic configuration only inside its disposable
namespace after the fixed layout and locks exist.

After the final enrollment observer, original key and encrypted state bytes are
checked before acknowledgement. No further host callback runs after enrollment
consumes those state witnesses. The retained earlier-phase witnesses and budget
are checked through final closure. Holding locks is cooperative exclusion, not
an atomic defense against arbitrary concurrent Root mutations.

The internal `install-macos-agent` coordinator now connects this bootstrap to
the existing finalization producers without releasing the initial transaction.
Original enrollment key/state/intent handles and the exclusive Store lock
transfer directly into Source, with the original budget and document cap.
The [complete transaction contract](complete-installation.md) defines retries
and the separate native qualification limits. Genuine signed payload delivery,
package/version reservation and approved source/signing freeze, notarization,
trust lifecycle, update, uninstall, MDM and native qualification are still open.
No Apple Developer account or qualified native ARM/Intel installation is implied.
Safari detection remains independent of the application proxy. Portable Linux
fixtures, synthetic PKI, stubbed native identities and compilation checks do not
qualify Darwin Open Directory/NSS, APFS, launchd, system trust or a real extension.
