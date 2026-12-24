//! Portable, in-process transfer custody for a local AI proxy.
//!
//! This crate starts no listener and authenticates no policy or OS peer. A trusted
//! adapter must verify those boundaries before supplying a Context or Decision.
//! The first codec accepts complete fixed-length HTTP/1.1 requests only; other
//! transports must remain unavailable until they have their own qualified codec.
#![forbid(unsafe_code)]

mod custody;
mod http1;
mod connect;
mod request_head;
mod response_head;
mod chunked;
mod body_io;
mod authority;
mod routing;
mod response;
mod streaming;

pub use custody::{Context, Decision, Failure, Pending, Permit};
pub use http1::{Error, Ingress, ReadFailure, Request, Scope, MAX_BODY_BYTES, MAX_HEAD_BYTES};
pub use connect::{ConnectError, ConnectHead, ConnectRequest, MAX_CONNECT_HEAD_BYTES, MAX_CONNECT_PARSE_BYTES};
pub use body_io::{read_fixed_body, FixedBodyError, MAX_FIXED_BODY_BYTES};
pub use chunked::{read_chunked_body, ChunkedBodyError, MAX_CHUNK_LINE_BYTES, MAX_CHUNK_OVERHEAD_BYTES, MAX_DECODED_CHUNK_BYTES};
pub use response_head::{ResponseHead, ResponseHeadError, encode_response_head, MAX_RESPONSE_HEAD_BYTES, MAX_RESPONSE_HEAD_FIELDS};
pub use request_head::{RequestHead, RequestHeadError, MAX_REQUEST_HEAD_BYTES, MAX_REQUEST_HEAD_FIELDS};
pub use authority::{Authority, FenceFailure, Lease};
pub use routing::{is_public_destination,RouteError, RoutePolicy, ResolvedRoute, MAX_RESOLVED_ADDRESSES, MAX_RESOLUTION_AGE};
pub use response::{relay_response, relay_response_observed, ResponseObserver, ResponseMetadata, ResponseMedia, ResponseTo, ResponseError, ResponseFailure, ResponseReport, MAX_RESPONSE_BODY_BYTES, MAX_RESPONSE_WIRE_BYTES};

pub use streaming::{relay_decoded_body, write_stream_chunk, flush_stream, StreamError, StreamFailure, StreamReport, MAX_STREAM_SCRATCH_BYTES};
