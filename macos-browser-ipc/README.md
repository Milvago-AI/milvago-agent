# macOS browser IPC

This internal library is a separate byte transport for the Safari native web
extension and the installed browser Agent. It does not start automatically and
is not an application proxy, flow authentication channel or SYSTEM broker.

The platform adapter must supply the installed App Group Mach service name and
protected signing requirements for both peers. Never derive either from browser
JSON. The listener enforces its requirement before accepting a connection and
sets it again on that connection for later messages. The client enforces the
service requirement before resuming its connection.

A request uses one fresh connection, one NSData frame and one reply, each at most
128 KiB. Foundation supplies the effective UID, PID and audit session. The Agent
adapter must replace client caller claims and restrict browser operations before
invoking the existing handler. Connection identity is not an attestation of a
person, a browser tab or a proxy network flow.

The process retains one admission budget across listeners and restarts: 32 live
connections, eight per UID, a 20-per-second token bucket with a burst of 60, and
at most 1024 account entries. Opening without sending an RPC also consumes a
token. A lease is not released before its constructor, callback and cancelled
timer have drained. The eight-second continuous clock cap begins at native
acceptance, is captured before uptime/UTC, and is never renewed for dispatch.

No native OS, signing, sandbox, installed extension, browser enforcement or DLP
qualification has been established. The optional Agent adapter is implemented behind the independent
Safari feature. The native producer, installation context and package still require
integration and qualification. This library does not solve Safari's missing BlockingResponse
API. Do not advertise DLP custody from DOM interception or a temporary DNR allow
window. Immutable Foundation/serialization copies are not securely erased.
