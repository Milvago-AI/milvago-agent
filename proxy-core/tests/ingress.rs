use milvago_proxy_core::{Context, Decision, Error, Pending, Request, Scope};
use std::time::{Duration, Instant};

fn request() -> Request {
    Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(), "ai.example.invalid", b"POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 6\r\n\r\nsecret".to_vec()).unwrap()
}
#[test]
fn response_ingress_is_unique_immutable_and_survives_body_rebuilding() {
    let (first, identity) = request().bind_ingress().unwrap(); let (second, other) = request().bind_ingress().unwrap();
    assert!(identity != other); assert!(first.ingress() == Some(identity)); assert!(second.ingress() == Some(other));
    let rebuilt = first.replace_body(b"safe".to_vec()).unwrap(); assert!(rebuilt.ingress() == Some(identity)); assert_eq!(rebuilt.body(), b"safe");
    assert!(matches!(first.bind_ingress(), Err(Error::Ingress)));
}
#[test]
fn response_ingress_follows_custody_but_is_not_serialized_into_http() {
    let (request, ingress) = request().bind_ingress().unwrap();
    let context = Context::new([1;32], [2;32], [3;32], "uid:1000".into(), [4;32], [5;32], 7, 8).unwrap();
    let mut permit = Pending::inspect(request, context.clone(), Instant::now() + Duration::from_secs(5), |_| Ok(Decision::Allow)).unwrap().decide(&context, Instant::now(), false).unwrap();
    assert!(permit.ingress() == Some(ingress)); assert_eq!(permit.method(), Some("POST"));
    let mut bytes = Vec::new(); permit.forward(&context, Instant::now(), &mut bytes).unwrap();
    assert!(permit.ingress().is_none()); assert_eq!(bytes, b"POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 6\r\n\r\nsecret");
}
