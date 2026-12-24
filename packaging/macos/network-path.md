# Application-proxy network path (internal)

Status: source implementation, portable tests and cross-compilation only. The
signed Provider, Network.framework callbacks, interface removal/reuse, VPNs and
native macOS matrix still require qualification. No host network setting changes.

For a covered flow, Root captures `isBound` and retains `networkInterface` before
Agent admission. The same retained interface supplies the transport attributes
and the later `nw_parameters_require_interface` call. It is not re-read from the
flow during connection establishment. A zero interface index refuses admission;
a binding with no observable interface remains eligible only for denial. The
interface reference is released after native operations drain, together with the
flow. The Provider implements no retry or fallback on another interface.

The TCP flags 1, 0x201 and 0x301 can request inspection. UDP, unknown attributes
and a bound flow without an observable interface cannot enter TLS inspection.
These flags do not grant application or send authority. Current application
identity, exact native route and codec, public destination IP, TLS material,
inspection/review and the single-use permit remain required. The upstream wire
binds its concrete address to the original authenticated flow; Agent cannot
substitute an address. Existing cancellation, quotas and deadlines still apply.

Apple documents the flow [interface binding](https://developer.apple.com/documentation/networkextension/neappproxyflow/isbound)
and the [required-interface parameter](https://developer.apple.com/documentation/network/nw_parameters_require_interface%28_%3A_%3A%29).
The connection also receives the original flow's metadata through
[`setMetadata`](https://developer.apple.com/documentation/networkextension/neappproxyflow/setmetadata%28_%3A%29).
Those APIs inform the implementation; cross-compilation does not establish
runtime behavior, VPN compatibility or continuity after interface replacement.

Name-only destinations remain refused before TLS entry. An interface-scoped
[`DNSServiceGetAddrInfo`](https://developer.apple.com/documentation/dnssd/DNSServiceGetAddrInfo%28_%3A_%3A_%3A_%3A_%3A_%3A_%3A%29)
lookup alone does not establish preservation of the source application's DNS/VPN
context. Starting a hostname NWConnection can engage remote establishment before
its address is vetted. No generic Agent resolver or connect-then-vet fallback is
used. Apple also documents
[`DNSServiceCreateDelegateConnection`](https://developer.apple.com/documentation/dnssd/dnsservicecreatedelegateconnection),
but its declaration was absent from the examined public SDK26.5/27 headers; this
work establishes neither third-party entitlement access nor audit-token/VPN
continuity for that API. A supported bounded resolver contract and native tests
remain required. This is a specific unresolved guarantee, not a claim that Apple
has no delegated DNS implementation.

This path applies to application proxying. Browser detection and Safari delivery
retain their separate mechanisms. Public macOS/Safari availability is unchanged.

The Provider closes its callback-admission gate under the same synchronization
as stop. Start, TCP and UDP callbacks enter before request preparation or
metadata access; their finalizers return their Rust ticket before leaving the
gate. Work transferred to a flow remains covered by the existing flow group.
Only after all admitted callbacks finalize does stop wait for routing queries,
flow operations and network-settings removal, in that order. The refresh timer
holds a query-group entry until its cancellation handler, after the last event
handler returns according to Apple's
[cancellation-handler contract](https://developer.apple.com/documentation/dispatch/dispatch_source_set_cancel_handler).
A zero reached before the stop waiter is installed remains claimable exactly
once. A duplicate stop cannot replace the original waiter.

The gate is bounded to 4096 overlapping callbacks. Overflow or unbalanced leave
latches a fault: subsequent intercepted flows are closed rather than deferred,
and the gate cannot announce a completed drain. A stuck callback or fault can
therefore prevent completion; native termination/recovery still needs testing.
Nine portable C schedules, including a coordinated two-thread overlap, exercise
the gate used by the Provider. They do not execute Objective-C, dispatch or NE.
SDK26.5/min15 ARM and Intel compilation checks cover both source editions.

This callback ordering is process-local and issues no authenticated retirement
receipt. OS stop completion, including the existing settings-clear error path,
is not a proof of successful settings removal, absence of retained flow custody,
process exit, global/multi-user quiescence or cleanup authority. Those independent
Root and platform observations remain mandatory before cleanup is implemented.
