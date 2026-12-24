# Portable proxy TLS transport

Apache-2.0 backend, included in the agent build graph only with the opt-in
`portable-proxy` feature. It starts no listener, installs no CA and changes no
proxy setting. Upstream connections require an explicit call from an adapter.

TLS 1.2/1.3 uses the pinned rustls ring provider, authenticated upstream roots and
mandatory certificate/name validation. An inbound identity answers exactly one
scoped SNI. HTTP/1.1 is the only qualified application protocol; absent ALPN is
treated as legacy HTTP/1.1. Early data and session resumption are disabled.
Handshake ciphertext is limited to 128 KiB in each direction. Request admission
and handshake have a maximum lifetime of 30 seconds. `IoDeadline` keeps both an
immutable monotonic cap and the original authenticated UTC cap; each operation
uses their minimum remaining duration. Authenticated adapters must use the
`*_bounded` entry points and `JsonAdmission::new_bounded`, carrying the installed
configuration lease's original clocks. The older `Instant` entry points capture
a wall cap at conversion and cannot attest an earlier UTC admission boundary.

`Incoming::accept_unix_guarded` and `SessionSlot::accept_json_unix_guarded` accept
an owned Unix stream already authenticated by the OS adapter. `DeadlineGuard`
adds immutable OS limits and cancellation; neither a guard nor a Unix descriptor
is peer, application-flow or document authority. TCP also supports guarded entry.
Extra limits only shorten the ordinary clocks, including above TLS-buffered
plaintext. Short guarded socket timeouts retry internally under the same budget;
a healthy wait pulse cannot reopen or expire the surrounding session.

A guard declares response support before application bytes are written. Its
separate response cap is prepared before the final governed flush and activated
only after that flush succeeds. It must preserve cancellation without reusing the
expired request cap, and cannot create another request permit. Guard setup can
still fail after writes have begun; already accepted bytes cannot be recalled.
A connector syscall can outlive a scheduling/suspend boundary; its slot remains
owned through return and the postcheck prevents a late TLS/application phase.
No hard OS cancellation or native resource/scheduling guarantee is made.

`Incoming` reads one framed request and closes after a failed or repeated read.
`Upstream::forward` consumes the connection and its custody permit, binds the
request host to the verified TLS name, caps IO by the permit deadline and flushes
the exact inspected bytes. `Sent` can only read responses; another request cannot
reuse the stream. A failure or partial send grants no retry authority.
`Sent::relay_to` returns one framed HTTP/1 response to its exact original ingress,
including chunked SSE or close-delimited bodies, then closes the client TLS stream
cleanly. Two clients of the same host cannot exchange their responses. A body
transformation preserves the original ingress identity. The response window is
captured immediately before the governed final flush (at most 180 seconds);
delaying the relay or trying to
increase a capped deadline never renews it. The raw `Read` path honours this same
window, including already buffered TLS plaintext. Checks occur above TLS and at
the owned TCP or Unix socket, before and after IO. Late reads use a temporary buffer and copy no plaintext
to the caller. Observed expiry or a socket timeout permanently closes the shared
IO state, even after a wrapper is recreated or the wall clock moves backwards.
A write already in flight may have accepted bytes before the postcheck: its exact
count is preserved, the stream becomes terminal, and the mandatory final flush
fails. OS writes already entered cannot be retracted. Native sleep/resume and
wall-clock adjustment behavior still need qualification; two clocks do not
provide an atomic cancellation guarantee. Responses are neither DLP input
nor retained conversation capture in this library.
`forward_authorized` uses the shared `Authority` gate and holds its publication
fence throughout deadline capping, validation, writing and flushing. Prefer it
over the lower-level entry point when using the shared authority adapter.

`establish_resolved` dials only the concrete port-443 candidates admitted by
`RoutePolicy`, with one deadline across attempts and no hostname lookup or
environment proxy. `establish_on_resolved_socket` checks an adapter-owned socket
against those exact IP/port candidates before TLS. Both retain the route context
and require matching custody at the final write, so reactivation cannot reuse a
private-address exception from an older publication. The raw `establish` entry
point remains available for adapters that already enforce routing and for isolated
synthetic fixtures; that contract must not be treated as automatic IP admission.

The trusted adapter must verify OS peer attribution, signed policy/catalogue,
current authority, trust material and destination IP before calling this library.
It must hold its authority publication fence throughout `forward`. A scoped DNS
name does not authorize a private IP or defend against DNS rebinding by itself.
The JSON session pipeline owns the received request through DLP, review, admission,
connection setup and its original response. `SessionBudget` reserves before a
worker/TLS handshake (maximum 64 concurrent sessions); a slot remains held during
review and response streaming, and is refunded after owned streams, buffers and
guard state are destroyed on drop or error. The owner must
drop expired/abandoned sessions: no timer automatically destroys a retained value.

`ReviewHandle` and `Confirmation` are consumed in process. The random challenge
is compared in constant time and binds the ingress, complete authority context
and original deadline. A handle is issued only once, and it cannot approve another
session. The OS adapter must authenticate its private UI and the person's actual
approval before accepting the response; the challenge never authenticates an OS
peer and must not be exposed to page script. `with_context` fences upstream setup
before TLS metadata leaves; authority is checked again at the application write.

A response budget also bounds connection setup and request sending: an already
expired response budget never starts the factory, and expiry during the factory
prevents application bytes. Use `ReadySession::send_bounded` (or the vetted OS
factory variant `send_via_budget`) while holding the installed configuration
fence. `ConnectBudget` carries the original clocks, additional OS guard, host and
context through connection setup and TLS. Use `establish_resolved_with_budget` or
`establish_on_resolved_socket_with_budget`; the low-level `establish_with_budget`
still requires a vetted destination. A guarded session rejects a legacy
`send_via_bounded` callback before invoking it, and rejects a returned stream
that did not retain its exact guard state. It consumes all request authority and returns a `ReplySession`; release
that fence before calling `ReplySession::relay`, while the reply retains its
admission slot and both streams. The convenience `exchange*` methods combine
both phases and therefore must not be enclosed in a configuration fence that
should end at the request flush. Neither phase renews the response window.

The root agent exposes this backend only with the `portable-proxy` build feature.
This build plumbing alone does not register a listener or advertise enforcement
health. When an edition supplies a compiled codec, the shared Mac agent source
path connects an authenticated native JSON session, complete inspection, optional
private confirmation and this governed TLS writer under the original authority
fence. This plumbing alone enables no native application profile. Root certificate lifecycle and OS integration
also have separate source implementations. Their native operation, complete
installation lifecycle and production packaging remain to be qualified.
Callers choosing raw `Read` over `relay_to` must supply their own response framing
and byte budgets. No product key is persisted or logged by this crate. Plaintext
is transient in memory, without a secure-erasure guarantee.

Tests use ephemeral certificates and synthetic local peers, never real services.
They do not qualify a browser, Network Extension, system trust installation or
production packaging. The tests must run in the documented isolated test bench.

The configuration follows the pinned rustls APIs for
[certificate resolution](https://docs.rs/rustls/0.23.46/rustls/server/trait.ResolvesServerCert.html),
[server configuration](https://docs.rs/rustls/0.23.46/rustls/server/struct.ServerConfig.html)
and [disabled client resumption](https://docs.rs/rustls/0.23.46/rustls/client/struct.Resumption.html).
