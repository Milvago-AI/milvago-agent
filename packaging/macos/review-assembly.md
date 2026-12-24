# Unsigned Review bundle assembly

Run `scripts/assemble-macos-review.py` only with isolated Python inside the
offline Linux factory sandbox. The outer coordinator supplies read-only frozen
sources, both role transports and its independently captured transfer records,
with bounded private scratch and no keychain, signer, network or host services.

The CLI takes `--source`, `--native-freeze`, `--resource-freeze`, `--plan`,
`--reservation`, `--target`, `--review-root`, `--review-capture`,
`--verifier-root`, `--verifier-capture` and `--output-parent`. Optional
`--stage-nonce` is exactly32 lowercase hexadecimal characters. Existing stages
are never replaced. Capture records are expected coordinator inputs, not proof
that compilation or independent capture occurred.

Both transports are reverified against the same frozen edition, Agent release,
source reference, target architecture and reservation. Verification recomputes
their Mach-O metadata, exact role-specific files and entitlements. The assembler
copies captured bytes into a new private directory containing exactly:

- `Milvago Review.app/Contents/Info.plist`;
- `Milvago Review.app/Contents/MacOS/milvago-macos-review`;
- `Milvago Review.app/Contents/MacOS/milvago-code-verifier`;
- `Signing/review.entitlements`;
- `Signing/code-verifier.entitlements`;
- `UNSIGNED_REVIEW_BUNDLE.json`.

All directories are mode0700 and files mode0600, owned by the sandbox user.
These are private factory capture permissions, not installed app permissions.
The receipt is written after verifying the payload and inventory. A partial
write or any error after attempted creation requires coordinator reconciliation;
even a present receipt does not override an unsuccessful process outcome. No
returned path authorizes cleanup, signing, execution or installation.

The Review and CodeVerifier signatures remain distinct. This phase never creates
`_CodeSignature/CodeResources`, runs either executable or signs the bundle.
The coordinator must stop the complete sandbox, independently capture its exact
known output files, validate the transfer, compare unsigned and signed captures,
and verify the complete native bundle before deriving release pins. Global
release availability, signer provenance, Developer ID, notarization, native
behavior and installation remain separate requirements.

Portable tests use synthetic empty-main executables with real metadata and
transport code. They do not manufacture a real Agent release or establish a
native signature, an independently observed production capture or an installed
Review/CodeVerifier application.

## Post-stop byte transport

`--export-root` writes only two precreated private leaves, `agent.bin` and
`resources.json`. The first contains Review; the second is a distinct closed
carrier containing the five other bundle files, including the verifier.
Each leaf remains bounded to128MiB, including base64 encoding. Oversized output
is refused without truncation. Neither filename nor carrier kind grants authority.
The parent must remove the complete producing sandbox before its FD-based copy.

`scripts/verify-macos-review.py` accepts the same frozen source, resource plan,
reservation and target, plus `--transport-root` and `--capture-record`. Run it in a
fresh isolated sandbox with read-only captured transport and frozen inputs. It
checks the parent's captured hashes, both actual Mach-O metadata profiles, the
exact six file bytes, canonical carrier, and recomputed receipt. The expected
intermediate phase transport identities are derived from canonical bytes; this
is not evidence that the intermediate compiler or capture operations occurred.
All signature, source-provenance and installation indicators stay false.

## Factory recipe

Both CLIs accept optional `--factory-recipe` using the closed context described
in [factory-recipe.md](factory-recipe.md). When supplied, the assembler actually
admits that recipe for each phase and checks the five read-only tool trees before
and after verification. Both phase receipts must commit the same admitted digest.
The assembly receipt and independent verifier summary carry it as
`factory_recipe_sha256`. Missing, mixed or altered commitments are refused; a
recipe-bearing bundle cannot be accepted through the historical no-recipe path.

The complete-bundle verifier admits the expected recipe itself, reconstructs both
phase transports and the complete assembly receipt, compares every byte, then
rechecks frozen source and actual tools before returning. It does not accept a
worker's digest as evidence of admission. Configurations are owned snapshots
that preserve planner manifest order; the stage name uses the verified context.

This remains a separate two-leaf bundle transport, not the generic accepted
three-leaf export for individual roles. Unit mutation tests use small read-only
tool trees and explicitly synthetic phase receipts. The post-stop pipeline uses
the actual mounted tool trees and recipe-bearing role builds, but its phase
records inside the producer are synthetic; only the final bundle is independently
captured after producer removal. Neither path establishes approved expectations,
image/launch custody, compiler faithfulness, registry authority or native support.
