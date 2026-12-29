# Complete Root transaction

`install-macos-agent` is the twenty-ninth supervised macOS Root operation in
Community, the Enterprise endpoint and the actual Enterprise Bridge. This is an
internal implementation contract, not a qualified installation recipe. Genuine
signed payloads, release reservation and source/signing approval, packaging,
notarization, native OS behavior and lifecycle delivery remain separate gates.

The command accepts no arguments. Nonterminal stdin carries one closed JSON
object, at most 2 MiB, with these fields:

| Field | Contract |
| --- | --- |
| `schema` | Integer `1` |
| `bootstrap_request` | JSON string containing the existing [initial bootstrap](initial-bootstrap.md) request, at most 64 KiB |
| `preparation_request` | JSON string containing the existing preparation schema, edition, release and ordered roots |

Nested JSON strings preserve the original parsers' duplicate-field checks.
Unknown fields, image/object values, invalid scalar types and malformed nested
documents refuse. Upstream roots undergo the same bounded canonical base64,
CA-certificate, root-store and duplicate checks as the actual upstream importer
before directory/account/enrollment effects. Empty roots remain valid for an
installation with no native TLS hosts. Admission against the real signed policy,
installation context and selected hosts happens later; preflight parsing grants
no context, CA issuance, system trust or publication authority.

The first installation has one 300-second deadline starting before input
and native observation. Preparation, publication and service startup share
the remaining time. The supervisor enforces the deadline and arms a fallback
for the worker group at 305 seconds. The worker has a 180-second CPU limit
and a 128 MiB file limit. A tighter inherited limit still applies.

The release update and service start repair operations keep their 120-second
deadline, 125-second fallback and 90-second CPU limit. Signed documents can
expire earlier. No input field selects a longer budget or renews a deadline.
Leases do not interrupt an already blocked kernel/native call.

The actual producer sequence is fixed directories, disabled local account,
authenticated runtime, private provision import, Root enrollment, package
delivery, preparation,
component placement, publication and supervised startup. The original directory
transaction and enrollment lock stay held. Phase descriptors share the same
locked enrollment open-file description. After HTTP completes, enrollment seals
the original key/state descriptors under the exclusive Store lock; its original
intent and all authenticated inputs transfer directly into Identity/Source.
No credential reserialization or reopened substitute Store forms this handoff.

The signed-document cap captured by enrollment and the original operation budget
follow Source into both component and observation budgets. The retained finish
borrows that Source, retains preparation/publication evidence through startup,
and returns its actual completion budgets. After the finish closes those
publication witnesses, the outer coordinator runs only checks on its still-open
original filesystem inputs and budgets. It invokes no further Host observer.
The Store and original outer witnesses close before final acknowledgement, with
all captured budgets checked again. Existing error-path and temporary-descriptor
close limitations remain; this is cooperative exclusion, not atomic protection
against arbitrary concurrent Root mutation.

An initial enrollment can resume its existing pending/accepted request under
the bootstrap rules. Once anchor, handoff or preparation progress exists, retry
opens the original complete Root Store under the retained enrollment lock,
requires the original enrollment intent and validates the current signed
documents and account/runtime/provision bindings. It does not POST, refetch or
rewrite the encrypted Store. This preserves the source to which downstream
journals are committed. A partial or invalid Store is refused rather than
reinterpreted as a new enrollment. Signed current policy overlays retain their
existing authenticated admission rules.

The existing finish then admits exact completed preparation, original partial
publication, pending startup or the final receipt. Changed requests, missing or
replaced original files, stale authorization, malformed final receipts and
ambiguous progress refuse without fallback, reset or rollback. A lost final
acknowledgement can leave all effects committed. A valid final receipt is
reopened rather than reconstructed or used to authorize fresh manufacture.

The native command retains its fixed external package before bootstrap. After
the locked enrolled Source exists, the [initial package delivery](first-install-package.md)
copies and verifies binary/Review/App/Safari/Provider sources at their fixed
private locations, then retains that delivery through finalization. It does not
manufacture those artifacts or adopt an unjournaled directory/account tree.
A private-CA configuration also requires its separate
approved delivery. No system trust or host proxy change is authorized by the
input format. Safari detection remains independent of the application proxy.

Portable qualification uses real Linux files, HTTPS with synthetic PKI, actual
service UID drops and framed child exchanges. Apple signature/authorization,
OD/NSS identity and launchctl behavior remain explicit stand-ins. The complete
fixture publishes the creator's synthetic OS identities separately from the
child request; the child independently compares measured facts to that request.
Directory fixtures retain their strict HTTPS flag when opening staged children.
These fixtures do not qualify Darwin ACLs, APFS durability, Mach, native consent,
system trust, effective maintenance or the required macOS ARM/Intel matrix.
