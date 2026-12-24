use crate::{
    Budget, FieldBudget, coverage,
    http_transport::{Fetched, Transport},
    identity,
};
use milvago_discovery_engine::{
    CoverageStatus, Entity, EntityDisplay, EntityKind, Field, MAX_ENTITIES, Relation, RelationKind,
    Snapshot, Source, default_http_paths, valid_http_path,
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    ops::ControlFlow,
};

#[derive(Clone, Debug)]
pub struct Target {
    pub address: SocketAddr,
    pub origin: Option<String>,
    // A runtime API declaration, not a kernel attestation of the backend.
    pub published: bool,
}

pub(crate) fn metadata_address(ip: IpAddr) -> bool {
    // A listed guest lease must not turn instance credentials into a probe target.
    match ip {
        IpAddr::V4(ip) => ip.octets() == [169, 254, 169, 254],
        IpAddr::V6(ip) => matches!(
            ip.segments(),
            [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254] | [0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254]
        ),
    }
}

pub fn admitted(address: SocketAddr, allowed: &[IpAddr]) -> bool {
    let ip = match address.ip() {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    };
    address.port() > 0
        && (ip.is_loopback() || allowed.contains(&ip))
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !metadata_address(ip)
}

#[derive(Clone, Debug)]
pub struct Connection {
    pub remote: SocketAddr,
    pub local: SocketAddr,
}

pub fn collect(
    snapshot: &mut Snapshot,
    targets: &[Target],
    allowed: &[IpAddr],
    budget: &Budget<'_>,
) -> usize {
    collect_with_connections(snapshot, targets, allowed, budget).0
}

pub fn collect_with_connections(
    snapshot: &mut Snapshot,
    targets: &[Target],
    allowed: &[IpAddr],
    budget: &Budget<'_>,
) -> (usize, Vec<Connection>) {
    collect_paths_with_connections(snapshot, targets, allowed, &default_http_paths(), budget)
}

pub fn collect_paths_with_connections(
    snapshot: &mut Snapshot,
    targets: &[Target],
    allowed: &[IpAddr],
    paths: &[String],
    budget: &Budget<'_>,
) -> (usize, Vec<Connection>) {
    if !valid_paths(paths) {
        coverage(snapshot, "http", CoverageStatus::Partial, false);
        return (0, vec![]);
    }
    let mut paths = paths.to_vec();
    let length = paths.len();
    paths.rotate_left(snapshot.sequence as usize % length);
    let mut consumed = 0;
    let mut pass = Pass {
        complete: targets.len() <= 128,
        field_budget: FieldBudget::new(snapshot),
        snapshot,
        connections: vec![],
        attempts: 0,
    };
    let mut seen = std::collections::BTreeSet::new();
    for target in targets.iter().take(128) {
        if budget.check().is_err() || pass.attempts >= 128 {
            pass.complete = false;
            break;
        }
        consumed += 1;
        if !seen.insert(target.address) {
            continue;
        }
        if !admitted(target.address, allowed) {
            pass.complete = false;
            continue;
        }
        // A stalled service must leave time for other listeners, including VM
        // endpoints. Keep all paths for a response group on this same deadline.
        let target_budget = budget.child(std::time::Duration::from_secs(if targets.len() > 1 {
            1
        } else {
            30
        }));
        if target_budget.check().is_err() {
            pass.complete = false;
            break;
        }
        let client = match Transport::new(target, allowed) {
            Ok(client) => client,
            Err(_) => {
                pass.complete = false;
                continue;
            }
        };
        if pass
            .probe_target(target, &client, &paths, &target_budget)
            .is_break()
        {
            break;
        }
    }
    let Pass {
        snapshot,
        connections,
        complete,
        ..
    } = pass;
    coverage(
        snapshot,
        "http",
        if complete {
            CoverageStatus::Available
        } else {
            CoverageStatus::Partial
        },
        complete,
    );
    (consumed, connections)
}

fn valid_paths(paths: &[String]) -> bool {
    let mut unique = std::collections::BTreeSet::new();
    !paths.is_empty()
        && paths.len() <= milvago_discovery_engine::MAX_HTTP_PATHS
        && paths
            .iter()
            .all(|path| valid_http_path(path) && unique.insert(path))
}

/// State shared by every target of one collection pass. `Break` ends the whole pass.
struct Pass<'a> {
    snapshot: &'a mut Snapshot,
    field_budget: FieldBudget,
    connections: Vec<Connection>,
    attempts: usize,
    complete: bool,
}
impl Pass<'_> {
    fn probe_target(
        &mut self,
        target: &Target,
        client: &Transport,
        paths: &[String],
        budget: &Budget<'_>,
    ) -> ControlFlow<()> {
        let mut endpoint_scheme = None;
        for path in paths {
            if budget.check().is_err() {
                self.complete = false;
                break;
            }
            let Some(response) = self.fetch(client, path, &mut endpoint_scheme, budget)? else {
                self.complete = false;
                continue;
            };
            let Some((fields, connection)) = response_fields(response, path) else {
                self.complete = false;
                continue;
            };
            let id = identity(
                "endpoint",
                &[&self.snapshot.scope, &target.address.to_string()],
            );
            if !record_endpoint(self.snapshot, target, &id)
                || !self
                    .field_budget
                    .insert(self.snapshot, &id, Source::Http, fields)
            {
                self.complete = false;
                return ControlFlow::Break(());
            }
            self.connections.push(connection);
        }
        ControlFlow::Continue(())
    }

    // Tries the schemes for one path; the first answer pins the origin of the whole group.
    fn fetch(
        &mut self,
        client: &Transport,
        path: &str,
        endpoint_scheme: &mut Option<&'static str>,
        budget: &Budget<'_>,
    ) -> ControlFlow<(), Option<Fetched>> {
        for scheme in ["http", "https"] {
            if endpoint_scheme.is_some_and(|selected| selected != scheme) {
                continue;
            }
            if self.attempts >= 128 {
                self.complete = false;
                return ControlFlow::Break(());
            }
            if budget.check().is_err() {
                self.complete = false;
                break;
            }
            self.attempts += 1;
            let unpinned_http = endpoint_scheme.is_none() && scheme == "http";
            if let Ok(found) = client.get(path, scheme == "https", unpinned_http, budget) {
                if unpinned_http && found.status == 400 {
                    continue;
                }
                // A response group describes one origin, including transport.
                // An error on a later path must not switch to another protocol.
                *endpoint_scheme = Some(scheme);
                return ControlFlow::Continue(Some(found));
            }
        }
        ControlFlow::Continue(None)
    }
}

// None for a refused or non-textual body, which cannot become evidence.
fn response_fields(
    response: Fetched,
    path: &str,
) -> Option<(BTreeMap<Field, Vec<String>>, Connection)> {
    let body = String::from_utf8(response.body?).ok()?;
    let mut fields = BTreeMap::from([
        (Field::HttpStatus, vec![response.status.to_string()]),
        (Field::HttpBody, vec![body]),
        (Field::HttpPath, vec![path.to_owned()]),
    ]);
    if let Some(content_type) = response.content_type {
        fields.insert(Field::HttpContentType, vec![content_type]);
    }
    Some((fields, response.connection))
}

// False when the graph is full.
fn record_endpoint(snapshot: &mut Snapshot, target: &Target, id: &str) -> bool {
    if snapshot.entities.iter().any(|entity| entity.id == id) {
        return true;
    }
    if snapshot.entities.len() >= MAX_ENTITIES {
        return false;
    }
    snapshot.entities.push(Entity {
        display: Some(EntityDisplay {
            address: Some(target.address),
            ..Default::default()
        }),
        id: id.into(),
        kind: EntityKind::Endpoint,
    });
    let Some(origin) = target
        .origin
        .as_ref()
        .filter(|origin| snapshot.entities.iter().any(|entity| entity.id == **origin))
    else {
        return true;
    };
    if snapshot.relations.len() >= MAX_ENTITIES {
        return false;
    }
    snapshot.relations.push(Relation {
        from: origin.clone(),
        to: id.into(),
        kind: if target.published {
            RelationKind::PublishedEndpoint
        } else {
            RelationKind::OwnsEndpoint
        },
        source: if target.published {
            "container-api-publication"
        } else {
            "socket-map"
        }
        .into(),
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::empty;
    use std::sync::atomic::Ordering;

    fn serve_fixture(
        listener: std::net::TcpListener,
        responds: bool,
        finished: &std::sync::atomic::AtomicBool,
    ) {
        use std::{
            io::{Read, Write},
            time::Duration,
        };
        listener.set_nonblocking(true).unwrap();
        let mut pending = vec![];
        while !finished.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if !responds {
                        // Keep the socket open without returning headers or a body.
                        pending.push(stream);
                        assert!(pending.len() <= 4);
                        continue;
                    }
                    // Windows accepted sockets inherit the listener's non-blocking mode.
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_millis(500)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_millis(500)))
                        .unwrap();
                    let mut request = [0; 4096];
                    let mut used = 0;
                    while used < request.len() {
                        let count = stream.read(&mut request[used..]).unwrap();
                        if count == 0 {
                            break;
                        }
                        used += count;
                        if request[..used].windows(4).any(|v| v == b"\r\n\r\n") {
                            break;
                        }
                    }
                    assert!(request[..used].starts_with(b"GET /"));
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .unwrap();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("fixture accept: {error}"),
            }
        }
    }

    #[test]
    fn stalled_endpoint_does_not_hide_a_later_service_or_split_its_response_group() {
        use std::{
            net::TcpListener,
            sync::{Arc, atomic::AtomicBool},
            time::Duration,
        };
        let stalled = TcpListener::bind("127.0.0.1:0").unwrap();
        let healthy = TcpListener::bind("127.0.0.1:0").unwrap();
        let targets: Vec<_> = [&stalled, &healthy]
            .into_iter()
            .map(|listener| Target {
                address: listener.local_addr().unwrap(),
                origin: None,
                published: false,
            })
            .collect();
        let finished = Arc::new(AtomicBool::new(false));
        std::thread::scope(|scope| {
            for (listener, responds) in [(stalled, false), (healthy, true)] {
                let finished = finished.clone();
                scope.spawn(move || serve_fixture(listener, responds, &finished));
            }
            let stop = AtomicBool::new(false);
            let mut snapshot = empty("endpoint", 1, 100);
            let (consumed, _) = collect_paths_with_connections(
                &mut snapshot,
                &targets,
                &[],
                &["/".into(), "/health".into()],
                &Budget::new(Duration::from_secs(3), &stop),
            );
            // Stop fixture threads before asserting, also on regression failure.
            finished.store(true, Ordering::Release);
            assert_eq!(consumed, 2);
            let id = identity("endpoint", &["endpoint", &targets[1].address.to_string()]);
            assert_eq!(snapshot.entities.len(), 1);
            assert_eq!(snapshot.entities[0].id, id);
            assert_eq!(snapshot.facts.len(), 2);
            let paths: std::collections::BTreeSet<_> = snapshot
                .facts
                .iter()
                .map(|fact| fact.fields[&Field::HttpPath][0].as_str())
                .collect();
            assert_eq!(paths, std::collections::BTreeSet::from(["/", "/health"]));
            assert!(
                snapshot
                    .facts
                    .iter()
                    .all(|fact| fact.entity_id == id && fact.source == Source::Http)
            );
            assert!(snapshot.relations.is_empty());
            assert_eq!(snapshot.coverage[0].status, CoverageStatus::Partial);
            milvago_discovery_engine::validate_snapshot(&snapshot).unwrap();
        });
    }

    #[test]
    fn ipv6_metadata_services_are_denied_even_when_explicitly_allowed() {
        for literal in [
            "[fd00:ec2::254]:80",
            "[fd20:ce::254]:443",
            "[FD00:EC2:0:0:0:0:0:254]:80",
        ] {
            let address: std::net::SocketAddr = literal.parse().unwrap();
            assert!(!super::admitted(address, &[address.ip()]));
        }
    }
}
