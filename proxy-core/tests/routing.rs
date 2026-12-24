use milvago_proxy_core::{Authority, Context, RouteError, RoutePolicy, Scope, MAX_RESOLUTION_AGE};
use std::{net::IpAddr, time::{Duration, Instant}};

fn context() -> Context { Context::new([1;32], [2;32], [3;32], "uid:1000".into(), [4;32], [5;32], 7, 8).unwrap() }
fn policy(ips: &[&str]) -> RoutePolicy { RoutePolicy::new(&Scope::new(["ai.example.invalid".into()]).unwrap(), "ai.example.invalid".into(), context(), ips.iter().map(|ip| ip.parse::<IpAddr>().unwrap())).unwrap() }
fn ip(text: &str) -> IpAddr { text.parse().unwrap() }
fn deadline() -> Instant { Instant::now() + Duration::from_secs(5) }

#[test]
fn resolved_public_destinations_keep_exact_host_addresses_and_context() {
    let route = policy(&[]).resolve([ip("8.8.8.8"), ip("2606:4700:4700::1111")], deadline()).unwrap();
    assert_eq!(route.host(), "ai.example.invalid"); assert_eq!(route.addresses(), [ip("8.8.8.8"), ip("2606:4700:4700::1111")]); assert!(route.context() == &context());
}
#[test]
fn any_forbidden_dns_answer_refuses_the_entire_set_before_dialing() {
    assert!(matches!(policy(&[]).resolve([ip("2620:4f:8000::1")], deadline()), Err(RouteError::ForbiddenAddress)));
    for forbidden in ["0.0.0.1", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "192.0.0.9", "192.0.2.1", "192.31.196.1", "192.52.193.1", "192.88.99.2", "192.168.0.1", "192.175.48.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "64:ff9b::a00:1", "2001::1", "2001:db8::1", "2002:7f00:1::1", "3fff::1", "5f00::1", "fc00::1", "fe80::1", "ff02::1"] {
        assert!(matches!(policy(&[]).resolve([ip("8.8.8.8"), ip(forbidden)], deadline()), Err(RouteError::ForbiddenAddress)), "{forbidden}");
    }
}
#[test]
fn private_ai_requires_an_exact_authenticated_host_specific_exception() {
    let permitted = policy(&["10.1.2.3", "fd00::1"]);
    assert!(permitted.resolve([ip("10.1.2.3"), ip("fd00::1")], deadline()).is_ok());
    assert!(matches!(permitted.resolve([ip("10.1.2.4")], deadline()), Err(RouteError::ForbiddenAddress)));
    assert!(matches!(policy(&[]).resolve([ip("10.1.2.3")], deadline()), Err(RouteError::ForbiddenAddress)));
}
#[test]
fn private_exceptions_cannot_authorize_metadata_loopback_or_transition_routes() {
    let scope = Scope::new(["ai.example.invalid".into()]).unwrap();
    for address in ["127.0.0.1", "169.254.169.254", "100.64.0.1", "8.8.8.8", "::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "fe80::1", "fd00:ec2::254", "fd20:ce::254"] {
        assert!(matches!(RoutePolicy::new(&scope, "ai.example.invalid".into(), context(), [ip(address)]), Err(RouteError::PrivatePolicy)));
    }
    assert!(matches!(RoutePolicy::new(&scope, "other.example.invalid".into(), context(), []), Err(RouteError::Scope)));
    assert!(matches!(RoutePolicy::new(&scope, "ai.example.invalid".into(), context(), [ip("10.1.2.3"); 2]), Err(RouteError::PrivatePolicy)));
}
#[test]
fn dns_answers_and_private_policy_are_bounded_and_unambiguous() {
    assert!(matches!(policy(&[]).resolve([], deadline()), Err(RouteError::Empty)));
    assert!(matches!(policy(&[]).resolve([ip("8.8.8.8"); 2], deadline()), Err(RouteError::Duplicate)));
    assert!(matches!(policy(&[]).resolve((1..=17).map(|n| IpAddr::from([8,8,8,n])), deadline()), Err(RouteError::TooMany)));
    let scope = Scope::new(["ai.example.invalid".into()]).unwrap();
    assert!(matches!(RoutePolicy::new(&scope, "ai.example.invalid".into(), context(), (1..=17).map(|n| IpAddr::from([10,0,0,n]))), Err(RouteError::PrivatePolicy)));
}
#[test]
fn resolved_route_never_renews_dns_or_authority_deadlines() {
    assert!(matches!(policy(&[]).resolve([ip("8.8.8.8")], Instant::now()), Err(RouteError::Expired)));
    let before = Instant::now(); let route = policy(&[]).resolve([ip("8.8.8.8")], before + Duration::from_secs(3600)).unwrap();
    assert!(route.deadline() <= Instant::now() + MAX_RESOLUTION_AGE);
    let shorter = deadline(); assert_eq!(policy(&[]).resolve([ip("8.8.8.8")], shorter).unwrap().deadline(), shorter);
}
#[test]
fn private_route_remains_bound_to_its_publication_after_reactivation() {
    let authority = Authority::new().unwrap(); let old = authority.publish(context(), deadline()).unwrap();
    let route_policy = RoutePolicy::new(&Scope::new(["ai.example.invalid".into()]).unwrap(), "ai.example.invalid".into(), old.context().clone(), [ip("10.1.2.3")]).unwrap();
    let route = route_policy.resolve([ip("10.1.2.3")], deadline()).unwrap();
    let new = authority.publish(context(), deadline()).unwrap();
    assert!(route.context() == old.context()); assert!(route.context() != new.context());
}
