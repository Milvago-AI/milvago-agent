# Local proxy core (development)

This Apache-2.0 crate is shared with the Enterprise endpoint. It has no third-party
dependencies and is not yet linked into either shipped agent. It does not advertise
a transport capability, start a listener, install a certificate, change proxy settings,
or replace any existing browser guard.

The first increment provides:

- a bounded, complete, fixed-length HTTP/1.1 request codec, restricted to exact DNS
  destinations from a trusted catalogue;
- rejection of fronting, ambiguous lengths, duplicated headers, folded headers,
  unsupported framing, upgrades and pipelined trailing bytes;
- inspection of the immutable request subsequently offered to the writer;
- a monotonic, single-use confirmation and write gate bound to authority, policy,
  catalogue, account, process, document, generation and revision;
- explicit partial-write accounting without granting a retry.

The response relay supports bounded HTTP/1.0/1.1 fixed, chunked and close-delimited
responses, including SSE payloads, HEAD/no-content semantics and up to four
informational responses. It refuses conflicting lengths, upgrades, malformed
chunks and unsafe/undeclared trailers. It preserves repeated cookies, removes
hop fields/proxy challenges and closes the connection after one response. Limits
are 8 MiB of body, 16 MiB of wire, 16 KiB per head and 16,384 chunks. Streaming
failures can follow partial writes; the error retains their exact accepted count.
Response processing follows [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html)
and [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html), with the stricter
qualified subset documented here. It does not inspect or retain response content.

An opaque ingress identity follows the received request through rebuilding and
custody. The TLS relay uses it to prevent replies being swapped across clients of
the same host. It is process-local, cannot be rebound and is never put in HTTP.

The sibling `proxy-inspection` crate connects a closed JSON codec to the existing
DLP engine. `Request::replace_body` rebuilds fixed-length framing and refuses
unhandled integrity/encoding fields. A rebuilt request has no approval until its
final bytes have passed inspection and received new custody.

`Authority` adds a shared publication fence. Each publication receives a private
instance/epoch binding, so publishing the same facts again never revives old
permits. Withdrawal and failed publication close the gate. Waiting publishers
stop new admissions without relying on the OS's reader/writer lock fairness.
`with_context` checks that same publication before bounded connection setup;
application data still requires a separate, freshly checked custody permit.
The transfer callback holds the read fence through its final TLS flush and caps
custody by the current lease. Revocation waits for an already admitted bounded
send; it cannot retract bytes already transmitted. Signature checks, revision
floors and OS identity remain the authority adapter's responsibility.

The borrowed `RequestHead` decoder parses exactly one complete HTTP/1.0/1.1
header section, with a 32 KiB/100-field syntax limit and no following body or
pipeline bytes. It retains field order, case, repetitions and raw value bytes;
a separate view extracts values without surrounding SP/HTAB. It reports one
leading CRLF explicitly. It authenticates no host and interprets no framing.
Adapters retain target-form, Host, CL/TE, method, body and transmission controls.
The fixed-length `Request` uses this same decoder but keeps its stricter
16 KiB/100-field, ASCII, unique-field, catalogue and body profile. It validates
raw ASCII before trimming, and refuses leading CRLF and HTTP/1.0. The generic
head creates no request, `Context`, pending custody or permit. Its caller owns
the input buffer and any erasure. The byte grammar follows
[RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.2).

`write_stream_chunk` and `flush_stream` share the response relay's bounded
interrupt handling and exact accepted-write accounting. `relay_decoded_body`
uses those same primitives for a caller-authorized, already-decoded body, without
inventing HTTP framing. Scratch belongs to the caller and is limited to 64 KiB.
An explicit optional byte cap distinguishes bounded profiles from deadline-only
streaming; `None` adds no byte cap. A cap is not EOF: one excess byte may be probed
but is never forwarded. The original absolute deadline and current guard remain
required through EOF and flush, including empty bodies. Counts use u64 with a margin checked before IO, and exclude any head
already sent. The representable counter limit refuses before an uncountable read. Observer data stays provisional and is discarded on every returned
failure; the caller initializes its metadata and admits evidence only on success.
These helpers grant no consent or custody and cannot interrupt a blocking IO call.
Partial accepted bytes cannot be recalled. Caller buffers require their own erasure.

`ResponseHead` provides borrowed HTTP/1.0/1.1 status and field syntax with a
32 KiB/100-field limit, exact CRLF termination and no following body. It retains
raw reason/field bytes, order, case and repetitions without Debug or authority.
The response relay consumes this decoder while keeping its stricter 16 KiB,
supported-status, framing, duplicate, hop and trailer profile and original lines.
`encode_response_head` validates one bounded stable set of borrowed fields before
mutating an empty caller-owned buffer. It preserves field values and repetitions,
adds `: ` separators and the required SP after the three-digit status, even with
an empty reason. Failure leaves output unchanged; it performs no IO, privacy/hop
filtering, framing admission or secure erasure. Syntax alone accepts any three
digits; adapters still decide which statuses/framing they support. See
[RFC 9112 section 4](https://www.rfc-editor.org/rfc/rfc9112.html#section-4).

`read_fixed_body` fills a caller-owned slice of at most 8 MiB, without reading
following bytes. Empty slices perform no IO. Physical EOF and explicit transport
errors remain distinct, and 1024 consecutive interruptions stop the read. The
fixed-length `Request` uses this same primitive for its remaining body, retains
any bytes already read with its head, and enforces its original absolute deadline
before each read and after completion. Its stricter 256 KiB body limit remains.
The chunk decoder shares the exact-read loop. All helpers leave partial buffers
provisional on failure; callers retain deadline, stream-discard and erasure duties.

The headerless `read_chunked_body` helper uses the same chunk-size/extension
byte grammar as the response relay. It fills caller-owned output and metadata
scratch, allocates no body copy, and returns a length only after the zero chunk
and an empty trailer section. Following bytes remain unread. Limits are 8 MiB
of decoded output, 32 KiB of total metadata and 1024 bytes per metadata line,
including CRLF. It tolerates terminal SP/HTAB on size lines; the response relay
keeps its stricter existing size-line profile and its separate line limits.
Extensions are ignored after syntax validation; trailers are refused. This is
not request admission, inspection, integrity verification or custody. The caller
must authorize framing from the complete head, enforce absolute IO deadlines,
discard a failed stream, and erase provisional caller-owned buffers as required.
A blocking read cannot be interrupted here; consecutive interruptions are capped.
The original fixed-length `Request` still rejects chunked request admission.
See [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1) and
[RFC 9110 quoted strings](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4).

The inner request codec accepts origin-form HTTP/1.1 only. A separate bounded outer
CONNECT codec accepts exact catalogue DNS destinations on port 443, rejects framing,
fronting and early payload, and retains proxy credentials only as untrusted metadata.
Parsing CONNECT never authenticates a peer, authorizes a tunnel or opens a socket.
The shared borrowed `ConnectHead` decoder checks the generic CONNECT syntax with
an 8 KiB/32-field bound, canonical DNS port443 and one matching Host. Body framing,
upgrades, controls, folded fields and trailing bytes are refused. Extension values
remain opaque HTTP field bytes, including obs-text; repeated extension fields do
not become instructions or authority. The decoder borrows its input and exposes
only the canonical host and port. Callers retain ownership of the raw buffer and
its erasure. For stream input, the adapter owns how subsequent tunnel bytes are
gated; this parser checks only the supplied slice.

`ConnectRequest::parse` uses that same decoder and adds its catalogue Scope,
4 KiB bound, unique allowlisted ASCII fields and 512-byte credential/user-agent
limits. Connection option tokens are compared without ASCII case distinctions.
Adapters using the generic head must still enforce their own authenticated peer,
host registration, policy, routing and TLS controls before opening a tunnel. The
generic data type creates no `Context`, custody or permit. Header syntax follows
[RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html#section-5), with field values
and connection options described by
[RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.1).
Legacy numeric IP spellings are refused in a DNS scope. HTTP/2, HTTP/3, chunked
request framing and upgrades still require qualified codecs and adapters.
`RoutePolicy` validates a complete concrete DNS answer set (at most 16 addresses)
before dialing. Its conservative generic HTTPS policy excludes special-purpose,
loopback, link-local, mapped and transition ranges. Only exact RFC1918/ULA
exceptions from authenticated administration are accepted for an individual host.
The result retains its publication context, concrete addresses and a DNS/lease
deadline capped at 30 seconds. It never resolves a name again during connection.
This policy follows the reviewed
[IANA IPv4 registry](https://www.iana.org/assignments/iana-ipv4-special-registry/)
and [IANA IPv6 registry](https://www.iana.org/assignments/iana-ipv6-special-registry/)
as of 2026-11-06. Special network environments, custom NAT64 prefixes, local VPN
routes and future registry changes require OS-adapter qualification; this static
address check does not establish the physical path or the server's TLS identity.
Known ULA metadata endpoints documented by
[AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html)
and [Google Cloud](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata)
are also excluded from private exceptions. This is not an exhaustive list of
infrastructure services a deployment may expose on private addresses.
The wire-body limit is not a DLP text limit: adapters
must decode a complete structured unit and enforce the DLP engine's own bounds.

## Adapter contract

This crate is an in-process library, not an authentication boundary. An adapter must:

1. Verify the signed policy and its recipient, installation and revision floors.
2. Derive account/process identity from the OS and establish document custody over
   a private authenticated channel. Never derive it from request headers or a page.
3. Validate upstream DNS/IP routing, TLS identity and the applicable catalogue route;
   matching a DNS name here alone does not authorize an address or request path.
4. Bound assembly, decoding, inspection, aggregate concurrency and memory before
   admission. Missing or ambiguous required context must refuse the transfer.
5. Run the authoritative inspection inside `Pending::inspect`. For transformations,
   rebuild framing and integrity headers, parse the new request, and inspect its final
   complete logical content before creating custody. No mutable body escapes custody.
6. Bind the deadline to the authorization lease and confirmation lifetime. A Boolean
   confirmation is trusted only after the adapter authenticates the actual person and
   exact pending transfer; it is not a page-supplied approval.
7. Hold the authority publication fence at `Permit::forward`, supply the current
   context, and cap the writer's IO deadline by `Permit::deadline()`. Expiry and a
   consecutive-interruption cap are checked between writes; the library cannot
   interrupt a blocking `Write` call.
8. Treat an IO error after partial writing as an observed partial effect, never a
   prevented send or evidence that the upstream did not receive anything.
9. Keep plaintext transient and out of logs; this crate does not claim secure erasure
   of Rust-owned HTTP buffers. Apply the retention policy in the telemetry owner.

Do not serialize `Permit`, persist it across restarts or supply a reconstructed
request to the writer. A permit only owns the exact request it inspected. Successful
writing is not evidence of provider acceptance or a completed conversation.

## Validation

The regression suites use synthetic requests and in-memory writers. Run them only
inside the approved offline OS-enforced sandbox, with read-only source/toolchain,
scratch-only writes, empty allowlisted environment, and resource/time limits:

```text
cargo test --offline --locked --manifest-path proxy-core/Cargo.toml
```

Use the same suite against the Enterprise mirror. Do not replace unavailable
sandbox execution with host execution. No macOS, Windows or Linux transport is
qualified by these unit tests alone.

The endpoint's optional Mac, Windows and Linux authority adapters keep independently verified
policy and catalogue receipts behind its installed-source boundary. Its current local
observation lasts at most 90 seconds and can be renewed only before it lapses after
rechecking the protected source and revision floors. A document's network refresh
expiry is provenance; changed documents still require fresh verification at real UTC.
Withdrawal, source changes and an expired local observation cannot reconstruct a
receipt from an old handle or stored JSON. Recording rechecks the current source and
floors under the existing Store/Lifecycle fences without creating a new lifetime.
This observation is separate from the Root flow's original request30/relay210 and the
Agent response180 caps. Network notices can raise a verified minimum without granting
a new permission. This source integration is not native runtime qualification, a
signed installation, or an enabled platform capability.

The Windows adapter reads the installed service state with its existing lock and
DPAPI-protected key. It shares the policy receipt, durable floor, refusal and
observation logic above. Publication keeps both the protected directory handles
and the state lock alive until the current entry is installed. Service startup
binds the actual service stop flag once; a standalone watch cannot manufacture a
service scope, and an observed stop cannot reopen. This authority wiring does not
start the Mac transport on Windows or qualify a Windows interception path.

On Linux, root enrollment now prepares a separate non-secret installation binding
under `/var/lib/milvago-proxy/<edition>/anchor.json`. It is published after the real
credential transfer and root anchor save. A private root record preserves the
installation UUID across retries; an existing public binding cannot reconstruct a
missing private record. Enrollment and removal share the same exclusive root lock.
The installer creates the dedicated public directories and an exact write-path
exception; secret configuration remains private. A bounded private journal makes
explicit manual changes restartable without minting another UUID or resetting the
discovery ledger. Setup and removal refuse an unfinished transition under the same
root lock, leaving the installed recovery command available.

The Linux reader checks that root binding against the real, effective and saved
service UID/GID. It opens only the compiled edition's existing state directory,
retains its real state lock, uses the existing AEAD/AAD and compares the state to a
protected, bounded `/etc/machine-id` read. It neither creates missing files nor
repairs permissions. It shares the signed-document, floor and refusal logic without
inventing a browser update key; Linux uses distinct installation/authority domains.
Root inputs are re-read at publication and renewal, including after a directory was
replaced. The service's actual stop flag and post-save online notification control
the common Owner. This does not start interception or turn a service UID, encrypted
state or clonable machine ID into code or flow attestation. Root changes are observed
when the source is checked; they are not an instantaneous cross-process revocation
channel. Native service namespaces, suspend/clock behavior and full transport
qualification remain required.
