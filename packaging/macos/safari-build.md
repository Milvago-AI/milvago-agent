# Unsigned Safari extension phase

The `safari-extension` role in `scripts/build-macos-native.py` compiles the real
`macos-safari` static library, then links the framework-provided
`_NSExtensionMain` entry with the dedicated eager chained-fixup recipe. It
requires the same offline, resource-bounded Linux sandbox as the other roles.
It never runs the resulting extension or accesses a signer or keychain.

The role requires both `--safari-input` and `--safari-input-sha256`. The input is
a closed object with `schema: 1`, `kind: "safari-agent-pin-input"`, the
`reservation_sha256`, the `native_source_sha256`, and a `pins` object containing
schema, edition, release, Team ID and exact Agent CDHashes. Its expected digest
comes independently from the coordinator and is computed over canonical JSON.
The compiler receives only the canonical `pins` bytes. The verifier independently
checks the same context and exact bytes in the unique read-only pin section.
A worker's receipt or carrier must never supply its own expected input digest.
Other build roles refuse these Safari inputs.

This binds one unsigned artifact to expected input bytes. It does not authenticate
those bytes. A production coordinator must derive the pins from the genuinely
signed Agent, with byte correspondence and source context checked, and commit the
input digest to the complete immutable build reservation. That complete object
must separately commit the resource reservation and the Safari input digest:
the input already commits the resource reservation, so adding its hash back into
that same resource reservation would create a circular dependency. The same
Safari input applies to both architectures; their artifact receipts retain their
own target and binary hash. The worker neither enforces global release uniqueness
nor authorizes a caller to rewrite reservations.

The phase has exactly 38 files: the Safari executable, byte-identical embedded and
external Info, the manifest and 33 frozen extension assets, the exact sandbox/App
Group entitlement request, and `UNSIGNED_SAFARI_EXTENSION_PHASE.json`. The bundle
is staged below `Safari/Milvago Safari.appex/Contents/`; it still needs to be
assembled into the verified containing application. Assets are re-derived from
the frozen resource plan; carrier paths never choose what is copied.

Both the input-envelope digest and the compiled-pin digest appear in the receipt
and are checked during independent post-stop transport verification. All outputs
retain `agent_pins_authenticated: false`, `needs_authenticated_agent_pins: true`
and `installable: false`, including outputs built with syntactically valid pins.
Tests use explicitly synthetic Agent hashes. They do not qualify signature trust,
Safari loading, native IPC, the complete app, installation or MDM rollout.
