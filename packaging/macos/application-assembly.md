# Unsigned containing application assembly

`scripts/assemble-macos-application.py` combines three independently supplied
phase transports: `containing-app`, `safari-extension` and `network-provider`.
Each must verify against the same frozen source, resource reservation, edition
and architecture. The Safari expected pin input and its digest come separately
from the coordinator. No path or receipt is treated as continuing authority.

The private output contains 51 files. Inside the fixed edition app are:

- the app executable, its byte-exact Info and eight files for four locales;
- `Contents/PlugIns/Milvago Safari.appex`, with its executable, Info, manifest
  and 31 frozen extension assets;
- `Contents/Library/SystemExtensions/ai.milvago.<edition>.network-proxy.systemextension`,
  with its executable, Info, four locales and `milvago-agent-pins.json`.

The Provider pin file is reconstructed from the same expected Agent pin set used
by Safari, using the Provider reader's nested `agent.cdhashes` schema. It has no
service UID, pathname or extra authority field. The three entitlement requests
and `UNSIGNED_CONTAINING_APPLICATION.json` remain outside the app. Every file is
created independently and exclusively in a private stage; no existing app is
modified. Stage files are not installation modes or signing approval.

The output's app files must fit the existing 64 MiB per-file and 128 MiB total
unsigned tree bounds. Signing growth and the final signed tree require another
check. Two fixed transport leaves preserve the current 128 MiB per-leaf protocol
bound; the base64 carrier must fit that bound as well. No export limit is raised.

`scripts/verify-macos-application.py` re-derives all three unsigned phases, the
Provider pin bytes, complete layout and receipt from the captured binaries and
frozen inputs. Reconstructed intermediate transport hashes establish byte
consistency; they do not prove historical compiler execution or capture. The
trusted coordinator must separately retain those observations, stop producers
before capture, and verify the final transport in another isolated environment.

Pins remain unauthenticated in every assembly result. The presence of both
extensions does not qualify activation: the controller implementation still
requires signed native tests. Signed Agent observations, the complete immutable release
reservation, outer and nested signatures, System Extension activation,
installation/update/uninstall transactions, and native manual/MDM qualification
remain required before delivery. This assembler does not install, sign, publish
or change any host proxy, trust store or service.

The containing app now includes the activation controller described in
`activation-controller.md`. Its source implementation is not native qualification.

## Factory recipe

The assembler and complete-bundle verifier accept optional `--factory-recipe`.
The assembler verifies all three phases using the same actually admitted recipe
and requires the same digest in all three phase receipts. The independent
verifier admits that recipe, reconstructs each phase and the complete bundle,
compares every byte and receipt, then rechecks source and tool contents before
acceptance. `factory_recipe_sha256` is carried in the assembly receipt and final
summary; omitted, mixed and modified commitments cannot silently downgrade to
the historical path. The expected Safari pin input remains a separate dependency.

Configurations are owned snapshots preserving planner manifest order. Candidate
names use the verified edition and release. The existing 51-file layout, per-file,
total-tree and two-carrier bounds remain in effect. These complete bundles retain
their own verifier and do not enter the individual-role three-leaf accepted export.

See [factory-recipe.md](factory-recipe.md) for the closed schema and five actual
read-only tool trees. Small-tree mutation tests and their synthetic phase receipts
do not prove compiler binding. The separate post-stop pipeline builds the selected
roles under the real measured fixture recipe and verifies the final captured
bundle in a fresh sandbox; intermediate phase records remain synthetic. Recipe
expectation approval, effective image/launch custody, authenticated pins, registry
commits, signing and native installation remain separate requirements.
