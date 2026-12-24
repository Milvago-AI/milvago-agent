# Local proxy inspection (development)

This Apache-2.0 library connects the portable proxy custody gate to the existing
`milvago-dlp-engine`. The opt-in `portable-proxy` agent source path connects it to
complete-unit inspection and, where explicitly enabled, private native review.
An edition-specific compiled codec is required; shared plumbing alone does not
provide or enable a native application profile.
This source integration does not establish a shipped or native-qualified agent.
The library starts no listener and installs no proxy, certificate or OS service.

The first codec admits an exact HTTP/1.1 route and a closed, typed JSON schema.
The trusted route adapter supplies that schema; request fields cannot supply it.
Every `Text` leaf is evaluated together in one complete DLP unit, including larger
units up to the engine's 256 KiB/2,048-value limits. Independent fragments never
create an aggregate approval. Unknown fields, duplicate decoded keys, missing
required fields, unexpected types and unsupported encodings close the transfer.

`Choice` describes fixed protocol constants from the qualified decoder. Never
derive its allowed values from a request. Other free-form strings must be `Text`.
Numbers, booleans and null are permitted only where the measured protocol defines
those metadata types. Numeric literals remain byte-for-byte intact during a
transformation, including numbers that cannot be represented exactly by `f64`.

The engine owns rule precedence, contextual conditions, masking, replacements and
its marker-aware final verification. The codec recodes the final text, verifies
that the bytes decode back to exactly that result, rebuilds `Content-Length`, and
creates new custody. Original bytes cannot be released after transformation.
Integrity or encoding headers that cannot safely be rebuilt refuse transformation.
Browser warnings and reviewed transformations require the core's private, single-use
confirmation gate; a later block overrides confirmation. Native review uses the
separate `Snapshot::new_native_review` contract described below; the historical
`Snapshot::new_native` entry point still refuses interactive results.

## Integration boundary

`inspect_json_readonly` accepts borrowed protocol parts from an adapter that
already owns framing, authentication and its transmission fence. It reuses the
same schema and complete-unit evaluator. Its result contains decision metadata
only, with no context, pending transfer, prompt bytes or send permit. A changed
mapping, transformation or confirmation refuses the original request; this API
does not implement a rewrite or approval flow. Every transmitted header must be
provided, and the compiled adapter must separately enforce its closed header
profile and exact outgoing model. Unknown protocol data remains the adapter's
responsibility, never evidence of an inspected empty document.

`Snapshot::new` validates engine structure; it does not authenticate authority.
The adapter must verify the signed policy, edition, installation, recipient,
revision and authorization lease before constructing a snapshot. Its context
digest must bind that exact policy, route catalogue/decoder and every frozen fact
(channel, tool, provider, model and all account/group/device facts). Policy, provider,
model and identity facts come from authenticated authority and qualified decoding,
never from arbitrary request fields, headers or a page. Missing facts remain
unknown to the engine. The existing constructor remains browser-only.

Snapshot::new_native is a separate, explicit path for an already authenticated
application adapter. Both inspection and native_inspection must be enabled;
journaling and content retention are independent. The tool must have a bounded
canonical identifier and cannot be one of the eight browser identifiers already
recognized by the agent/codec. This is a syntax/confusion guard, not a complete
browser classifier: the OS adapter must identify images and all their aliases.
Matching native warnings/unknown prevention scope block, and this constructor
does not select interactive native review. An unrelated browser-only or unmatched
review rule does not globally disable native traffic. This constructor verifies
no application, signature or flow, activates no native feature in either edition,
and provides no concrete provider decoder. Private connectors remain edition-specific.

`Snapshot::new_native_review` is an explicit alternative for an adapter that
already owns a qualified application/codec profile, a ready per-user review
runtime and its live OS-bound flow. The context must bind that exact profile and
runtime. It prepares a decision and the final-text preview; it does not authenticate
the person, approve an executable or permit sending by itself. The adapter must
obtain the private, single-use confirmation and recheck its original authority
at the final governed write. The shared Mac agent source path connects these steps when its edition supplies
a compiled codec. The library alone enables no native application profile;
runtime, signing and application coverage remain unqualified.

Use `Snapshot::context()` for the frozen context, then obtain a fresh authoritative
context at the final write while holding the publication fence described in
`proxy-core/README.md`. Cap every IO deadline by the permit's absolute deadline.
An authenticated confirmation belongs to the exact pending transfer and person.

This codec accepts uncompressed JSON and ordinary text submissions only. It does
not qualify a provider schema, uploads, multipart/form/protobuf, HTTP/2/3,
WebSockets, TLS, OS peer attribution, Safari, or any macOS transport. A route must
remain unavailable until its actual adapter and complete transport pass their
own qualification. Engine readiness alone must never advertise prevention.

The library returns frozen decision metadata without exposing prompt text through
that API. A separate `review_preview()` accessor exists only for an authenticated
private OS review adapter. It returns every final decoded text and the exact
qualified route host for Confirm decisions; it contains no original text replaced
by a transformation. Block, Allow and unreviewed transformations have no preview.
The adapter must publish the complete preview without truncation on its private,
role-authenticated channel, retain the original session and enforce its original
UTC and monotonic deadline. Reading a preview authenticates no OS fact or person,
and does not by itself enable native confirmation. Only the explicit
`new_native_review` path and the authenticated adapter can prepare and consume
that confirmation. It persists nothing and does not guarantee secure erasure
of its Rust buffers. Inspection, journaling and content retention remain separate permissions.
The telemetry owner must distinguish preparation, partial writing, upstream
acceptance and actual observation; writing bytes alone proves no provider result.

## Validation

The integration suite uses the real DLP engine, synthetic policies/requests and
in-memory writers. Run both editions in the approved offline sandbox with source,
compiler and prepared dependency registry read-only, scratch-only writes, empty
allowlisted environment and CPU/memory/process/disk/output/wall-clock limits:

```text
cargo test --offline --locked --manifest-path proxy-inspection/Cargo.toml
```

On the development workstation the parent runner outside the product repositories
provides those controls and runs both proxy crates in both editions. Cross-target
`cargo check --tests` verifies compilation only; it does not execute native tests,
link or sign a complete agent, or qualify an OS transport.
