use super::*;
use crate::{empty,http};
use std::{io::{Read,Write},net::TcpListener,sync::atomic::{AtomicBool,Ordering},thread};

struct Server{address:SocketAddr,worker:thread::JoinHandle<Vec<u8>>}
impl Server{
    fn finish(self)->Vec<u8>{self.worker.join().unwrap()}
    fn plain(ip:IpAddr,response:Vec<u8>,delay:Duration,stop:Option<Arc<AtomicBool>>)->Self{
        Self::start(ip,None,response,delay,stop)
    }
    fn start(ip:IpAddr,tls:Option<Arc<rustls::ServerConfig>>,response:Vec<u8>,delay:Duration,stop:Option<Arc<AtomicBool>>)->Self{
        let listener=TcpListener::bind(SocketAddr::new(ip,0)).unwrap();Self::on_listener(listener,tls,response,delay,stop)
    }
    fn on_listener(listener:TcpListener,tls:Option<Arc<rustls::ServerConfig>>,response:Vec<u8>,delay:Duration,stop:Option<Arc<AtomicBool>>)->Self{
        let address=listener.local_addr().unwrap();listener.set_nonblocking(true).unwrap();
        let worker=thread::spawn(move||{
            let deadline=Instant::now()+Duration::from_secs(3);
            let mut stream=loop{match listener.accept(){Ok((stream,_))=>break stream,Err(e)if e.kind()==std::io::ErrorKind::WouldBlock&&Instant::now()<deadline=>thread::sleep(Duration::from_millis(2)),Err(_)=>return vec![]}};
            // On Windows an accepted socket inherits the listener's nonblocking mode.
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();stream.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
            let mut request=Vec::new();
            fn exchange(io:&mut impl ReadWrite,request:&mut Vec<u8>,response:&[u8],delay:Duration,stop:Option<&AtomicBool>){
                let mut byte=[0];while request.len()<8192&&!request.ends_with(b"\r\n\r\n"){
                    match io.read(&mut byte){Ok(1)=>request.push(byte[0]),_=>return,}
                }
                if let Some(stop)=stop{stop.store(true,Ordering::Release);}
                thread::sleep(delay);let _=io.write_all(response);let _=io.flush();
            }
            match tls{
                Some(config)=>{let connection=rustls::ServerConnection::new(config).unwrap();let mut io=rustls::StreamOwned::new(connection,stream);exchange(&mut io,&mut request,&response,delay,stop.as_deref());},
                None=>exchange(&mut stream,&mut request,&response,delay,stop.as_deref()),
            }request
        });Self{address,worker}
    }
}
trait ReadWrite:Read+Write{}
impl<T:Read+Write> ReadWrite for T{}
fn target(address:SocketAddr)->Target{Target{address,origin:None,published:false}}
fn reply(body:&[u8])->Vec<u8>{let mut bytes=format!("HTTP/1.1 200 OK\r\nContent-Type: Text/HTML; charset=UTF-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();bytes.extend_from_slice(body);bytes}
fn probe(server:&Server)->(Transport,AtomicBool){(Transport::new(&target(server.address),&[]).unwrap(),AtomicBool::new(false))}
fn fixture_tls(name:&str,expired:bool)->(Arc<rustls::ServerConfig>,Arc<ClientConfig>){
    let key=rcgen::KeyPair::generate().unwrap();let mut params=rcgen::CertificateParams::new(vec![name.into()]).unwrap();
    if expired{params.not_before=rcgen::date_time_ymd(1999,1,1);params.not_after=rcgen::date_time_ymd(2000,1,1);}
    let certificate=params.self_signed(&key).unwrap();let mut roots=RootCertStore::empty();roots.add(certificate.der().clone()).unwrap();
    let config=rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().unwrap()
        .with_no_client_auth().with_single_cert(vec![certificate.der().clone()],rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into()).unwrap();
    (Arc::new(config),tls_config(roots).unwrap())
}
#[test]
fn http_transport_actual_collector_get_uses_only_admitted_endpoint_and_real_tuple(){
    let server=Server::plain("127.0.0.1".parse().unwrap(),reply(b"fixture"),Duration::ZERO,None);let stop=AtomicBool::new(false);let mut snapshot=empty("fixture",1,1_700_000_000);
    let (consumed,connections)=http::collect_paths_with_connections(&mut snapshot,&[target(server.address)],&[],&["/probe".into()],&Budget::new(Duration::from_secs(2),&stop));
    let request=String::from_utf8(server.finish()).unwrap();assert!(request.starts_with("GET /probe HTTP/1.1\r\n"));assert!(!request.to_ascii_lowercase().contains("authorization:"));assert!(!request.to_ascii_lowercase().contains("cookie:"));assert!(request.to_ascii_lowercase().contains("user-agent: milvago-discovery/1"));
    assert_eq!(consumed,1);assert_eq!(snapshot.facts.len(),1);assert_eq!(snapshot.facts[0].fields[&milvago_discovery_engine::Field::HttpBody],["fixture"]);assert_eq!(connections.len(),1);assert!(connections[0].remote.ip().is_loopback());assert!(connections[0].local.ip().is_loopback());assert!(connections[0].local.port()>0);
}
#[test]
fn http_transport_ipv6_loopback_keeps_literal_authority_and_peer(){
    let server=Server::plain("::1".parse().unwrap(),reply(b"v6"),Duration::ZERO,None);let (transport,stop)=probe(&server);let fetched=transport.get("/",false,false,&Budget::new(Duration::from_secs(2),&stop)).unwrap();
    assert_eq!(fetched.connection.remote,server.address);assert_eq!(fetched.body.unwrap(),b"v6");let request=String::from_utf8(server.finish()).unwrap();assert!(request.to_ascii_lowercase().contains(&format!("host: {}",authority(fetched.connection.remote))));
}
#[test]
fn http_transport_scope_is_routing_data_and_missing_scope_is_refused(){
    let address:SocketAddr="[fe80::77%7]:34567".parse().unwrap();let transport=Transport::new(&target(address),&[address.ip()]).unwrap();assert_eq!(transport.address,address);assert_eq!(authority(address),"[fe80::77]:34567");
    let missing:SocketAddr="[fe80::77]:34567".parse().unwrap();assert!(Transport::new(&target(missing),&[missing.ip()]).is_err());
}
#[test]
fn http_transport_tls_validates_the_ip_certificate_without_a_dns_alias(){
    let (config,client)=fixture_tls("127.0.0.1",false);let server=Server::start("127.0.0.1".parse().unwrap(),Some(config),reply(b"tls"),Duration::ZERO,None);
    let (mut transport,stop)=probe(&server);transport.test_tls=Some(client);let result=transport.get("/",true,false,&Budget::new(Duration::from_secs(2),&stop)).unwrap();assert_eq!(result.body.unwrap(),b"tls");assert!(server.finish().starts_with(b"GET / HTTP/1.1\r\n"));
}
#[test]
fn http_transport_tls_rejects_wrong_ip_dns_only_and_expired_certificates(){
    for (name,expired)in[("192.0.2.1",false),("localhost",false),("127.0.0.1",true)]{
        let(config,client)=fixture_tls(name,expired);let server=Server::start("127.0.0.1".parse().unwrap(),Some(config),reply(b"rejected"),Duration::ZERO,None);let(mut transport,stop)=probe(&server);transport.test_tls=Some(client);
        assert!(transport.get("/",true,false,&Budget::new(Duration::from_secs(2),&stop)).is_err());assert!(server.finish().is_empty());
    }
}
#[test]
fn http_transport_system_roots_do_not_trust_the_fixture_self_signed_certificate(){
    let(config,_)=fixture_tls("127.0.0.1",false);let server=Server::start("127.0.0.1".parse().unwrap(),Some(config),reply(b"rejected"),Duration::ZERO,None);let(transport,stop)=probe(&server);
    assert!(transport.get("/",true,false,&Budget::new(Duration::from_secs(2),&stop)).is_err());assert!(server.finish().is_empty());
}
#[test]
fn http_transport_chunked_response_is_complete_and_bounded(){
    let raw=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: Text/HTML; charset=UTF-8\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Fixture: done\r\n\r\n".to_vec();
    let server=Server::plain("127.0.0.1".parse().unwrap(),raw,Duration::ZERO,None);let(transport,stop)=probe(&server);let fetched=transport.get("/",false,false,&Budget::new(Duration::from_secs(2),&stop)).unwrap();assert_eq!(fetched.body.unwrap(),b"hello");assert_eq!(fetched.content_type.as_deref(),Some("text/html"));server.finish();
}
#[test]
fn http_transport_incomplete_and_oversized_bodies_keep_only_the_response_head(){
    for raw in [b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc".as_slice(),b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n",b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nQ\r\ninvalid\r\n"]{
        let server=Server::plain("127.0.0.1".parse().unwrap(),raw.to_vec(),Duration::ZERO,None);let(transport,stop)=probe(&server);let fetched=transport.get("/",false,false,&Budget::new(Duration::from_secs(2),&stop)).unwrap();assert_eq!(fetched.status,200);assert!(fetched.body.is_none());server.finish();
    }
}
#[test]
fn http_transport_redirects_and_initial_http400_do_not_wait_for_the_body(){
    for(status,discard)in[(302,false),(400,true)]{
        let raw=format!("HTTP/1.1 {status} Fixture\r\nLocation: http://example.invalid/\r\nContent-Length: 65535\r\n\r\n").into_bytes();let server=Server::plain("127.0.0.1".parse().unwrap(),raw,Duration::ZERO,None);
        let(transport,stop)=probe(&server);let fetched=transport.get("/",false,discard,&Budget::new(Duration::from_secs(2),&stop)).unwrap();assert_eq!(fetched.status,status);assert!(fetched.body.is_none());server.finish();
    }
}
#[test]
fn http_transport_deadline_covers_a_stalled_response(){
    let server=Server::plain("127.0.0.1".parse().unwrap(),reply(b"late"),Duration::from_millis(300),None);let(transport,stop)=probe(&server);let started=Instant::now();
    assert!(matches!(transport.get("/",false,false,&Budget::new(Duration::from_millis(80),&stop)),Err("timeout")));assert!(started.elapsed()<Duration::from_millis(250));server.finish();
}
#[test]
fn http_transport_cancellation_during_response_discards_the_result(){
    let stop=Arc::new(AtomicBool::new(false));let server=Server::plain("127.0.0.1".parse().unwrap(),reply(b"late"),Duration::from_millis(100),Some(stop.clone()));let transport=Transport::new(&target(server.address),&[]).unwrap();
    assert!(matches!(transport.get("/",false,false,&Budget::new(Duration::from_secs(1),&stop)),Err("cancelled")));server.finish();
}
#[test]
fn http_transport_disallowed_addresses_and_non_path_inputs_never_connect(){
    for literal in ["169.254.169.254:80","[fd00:ec2::254]:80","0.0.0.0:80","224.0.0.1:80"]{let address:SocketAddr=literal.parse().unwrap();assert!(Transport::new(&target(address),&[address.ip()]).is_err());}
    let transport=Transport::new(&target("127.0.0.1:1".parse().unwrap()),&[]).unwrap();let stop=AtomicBool::new(false);
    for path in ["/probe?x=1", "data:image/png;base64,AA", "https://example.invalid/", "/\r\nX-Injected: value", ""]{assert!(matches!(transport.get(path,false,false,&Budget::new(Duration::from_secs(1),&stop)),Err("path_refused")));}
}
#[test]
fn http_transport_async_context_is_refused_without_a_nested_runtime_panic(){
    let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();runtime.block_on(async{assert!(Transport::new(&target("127.0.0.1:1".parse().unwrap()),&[]).is_err());});
}
#[test]
fn http_transport_driver_cleanup_waits_for_the_actual_task_destructor(){
    struct Witness(Arc<AtomicBool>);impl Drop for Witness{fn drop(&mut self){self.0.store(true,Ordering::Release);}}
    let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();let stopped=Arc::new(AtomicBool::new(false));let ready=Arc::new(AtomicBool::new(false));
    runtime.block_on(async{
        let signal=stopped.clone();let admitted=ready.clone();let mut driver=Some(tokio::spawn(async move{
            let _witness=Witness(signal);admitted.store(true,Ordering::Release);std::future::pending::<()>().await;Ok(())
        }));
        tokio::task::yield_now().await;assert!(ready.load(Ordering::Acquire));close_driver(&mut driver).await;assert!(driver.is_none());assert!(stopped.load(Ordering::Acquire));
    });
}
#[test]
fn http_transport_cancel_after_headers_closes_the_socket_before_another_request(){
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();let stop=Arc::new(AtomicBool::new(false));let observed=stop.clone();
    let worker=thread::spawn(move||{
        let(stream,_)=listener.accept().unwrap();stream.set_read_timeout(Some(Duration::from_millis(300))).unwrap();let mut stream=stream;
        let mut request=Vec::new();let mut byte=[0];while !request.ends_with(b"\r\n\r\n")&&request.len()<8192{if stream.read(&mut byte).unwrap_or(0)!=1{return false;}request.push(byte[0]);}
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n").unwrap();observed.store(true,Ordering::Release);
        match stream.read(&mut byte){Ok(0)=>true,Err(e)if e.kind()==std::io::ErrorKind::ConnectionReset=>true,_=>false}
    });
    let transport=Transport::new(&target(address),&[]).unwrap();let result=transport.get("/",false,false,&Budget::new(Duration::from_secs(1),&stop));assert!(matches!(result,Err("cancelled")));assert!(worker.join().unwrap());
    assert_eq!(transport.address,address);
}
#[test]
fn http_transport_per_operation_cap_does_not_forget_an_already_observed_head(){
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();let worker=thread::spawn(move||{
        let(mut stream,_)=listener.accept().unwrap();stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();let mut request=Vec::new();let mut byte=[0];
        while !request.ends_with(b"\r\n\r\n")&&request.len()<8192{if stream.read(&mut byte).unwrap_or(0)!=1{return;}request.push(byte[0]);}
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n").unwrap();thread::sleep(Duration::from_millis(2200));let _=stream.write_all(b"x");
    });
    let transport=Transport::new(&target(address),&[]).unwrap();let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(3),&stop);
    let fetched=transport.get("/",false,false,&budget).unwrap();assert_eq!(fetched.status,200);assert!(fetched.body.is_none());assert!(budget.check().is_ok());worker.join().unwrap();
}

#[test]
fn http_transport_environment_proxies_and_credentials_are_ignored(){
    if std::env::var("MLV_HTTP_TEST_CHILD").as_deref()==Ok("proxy"){
        let server=Server::plain("127.0.0.1".parse().unwrap(),reply(b"direct"),Duration::ZERO,None);let(transport,stop)=probe(&server);assert_eq!(transport.get("/",false,false,&Budget::new(Duration::from_secs(2),&stop)).unwrap().body.unwrap(),b"direct");
        let request=String::from_utf8(server.finish()).unwrap().to_ascii_lowercase();assert!(!request.contains("authorization:"));assert!(!request.contains("proxy-authorization:"));assert!(!request.contains("cookie:"));return;
    }
    let mut command=std::process::Command::new(std::env::current_exe().unwrap());
    command.args(["--exact","http_transport::tests::http_transport_environment_proxies_and_credentials_are_ignored","--nocapture"])
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME","/scratch/home").env("TMPDIR","/scratch/tmp").env("MLV_HTTP_TEST_CHILD","proxy")
        .env("HTTP_PROXY","http://fixture:fixture@127.0.0.1:1").env("HTTPS_PROXY","http://127.0.0.1:1").env("ALL_PROXY","socks5://127.0.0.1:1").env("NO_PROXY","");
    // Winsock needs SystemRoot to load the provider in this isolated child.
    #[cfg(windows)]
    command.env("SystemRoot",std::env::var_os("SystemRoot").unwrap());
    let output=command.output().unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
}
#[test]
fn http_transport_ambient_certificate_paths_are_refused_without_environment_mutation(){
    if std::env::var("MLV_HTTP_TEST_CHILD").as_deref()==Ok("roots"){assert!(matches!(system_tls(),Err("ambient_tls_roots_refused")));return;}
    for name in ["SSL_CERT_FILE","SSL_CERT_DIR"]{
        let output=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","http_transport::tests::http_transport_ambient_certificate_paths_are_refused_without_environment_mutation","--nocapture"])
            .env_clear().env("PATH","/usr/bin:/bin").env("HOME","/scratch/home").env("TMPDIR","/scratch/tmp").env("MLV_HTTP_TEST_CHILD","roots").env(name,"/scratch/nonexistent-fixture-cert-path").output().unwrap();
        assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
    }
}
#[test]
fn http_transport_actual_response_group_does_not_switch_scheme_after_body_refusal(){
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();listener.set_nonblocking(true).unwrap();
    let worker=thread::spawn(move||{
        let deadline=Instant::now()+Duration::from_secs(3);let mut paths=Vec::new();
        for _ in 0..2{
            let mut stream=loop{match listener.accept(){Ok((stream,_))=>break stream,Err(e)if e.kind()==std::io::ErrorKind::WouldBlock&&Instant::now()<deadline=>thread::sleep(Duration::from_millis(2)),_=>return paths}};
            // On Windows an accepted socket inherits the listener's nonblocking mode.
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_millis(500))).unwrap();let mut bytes=Vec::new();let mut byte=[0];
            while !bytes.ends_with(b"\r\n\r\n")&&bytes.len()<8192{if stream.read(&mut byte).unwrap_or(0)!=1{return paths;}bytes.push(byte[0]);if bytes[0]!=b'G'{paths.push("unexpected-tls".into());return paths;}}
            let text=String::from_utf8(bytes).unwrap();let path=text.split_whitespace().nth(1).unwrap().to_string();
            let response=if path=="/bad"{b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc".to_vec()}else{reply(b"good")};paths.push(path);stream.write_all(&response).unwrap();
        }paths
    });
    let stop=AtomicBool::new(false);let mut snapshot=empty("fixture",2,1_700_000_000);
    http::collect_paths_with_connections(&mut snapshot,&[target(address)],&[],&["/bad".into(),"/good".into()],&Budget::new(Duration::from_secs(3),&stop));
    assert_eq!(worker.join().unwrap(),["/bad","/good"]);assert_eq!(snapshot.facts.len(),1);assert_eq!(snapshot.facts[0].fields[&milvago_discovery_engine::Field::HttpPath],["/good"]);
}
#[test]
fn http_transport_binary_http_body_is_not_projected_as_text(){
    let server=Server::plain("127.0.0.1".parse().unwrap(),reply(b"\x89PNG\r\n\x1a\n"),Duration::ZERO,None);let stop=AtomicBool::new(false);let mut snapshot=empty("fixture",1,1_700_000_000);
    http::collect_paths_with_connections(&mut snapshot,&[target(server.address)],&[],&["/".into()],&Budget::new(Duration::from_secs(2),&stop));assert!(snapshot.facts.is_empty());assert!(server.finish().starts_with(b"GET / HTTP/1.1\r\n"));assert!(!snapshot.complete);
}

#[cfg(target_os="linux")]
#[test]
#[ignore = "Owned offline network namespace, UID0 and only CAP_NET_ADMIN required"]
fn scoped_http_root_real_link_local_socket_and_tls_keep_the_admitted_zone(){
    use std::os::fd::{AsRawFd,FromRawFd,OwnedFd};
    assert_eq!(unsafe{libc::geteuid()},0);
    let status=std::fs::read_to_string("/proc/self/status").unwrap();let cap=status.lines().find_map(|line|line.strip_prefix("CapEff:\t")).unwrap();assert_eq!(u64::from_str_radix(cap,16).unwrap(),1<<12);
    let mut active=Vec::new();
    for row in std::fs::read_dir("/sys/class/net").unwrap(){
        let row=row.unwrap();if !row.path().is_dir(){continue;}
        let flags=std::fs::read_to_string(row.path().join("flags")).unwrap();let flags=u64::from_str_radix(flags.trim().trim_start_matches("0x"),16).unwrap();
        if flags&1!=0{active.push(row.file_name());}
    }
    assert_eq!(active,[std::ffi::OsString::from("lo")]);
    let index=unsafe{libc::if_nametoindex(c"lo".as_ptr())};assert!(index>0);let ip:std::net::Ipv6Addr="fe80::77".parse().unwrap();
    let raw=unsafe{libc::socket(libc::AF_NETLINK,libc::SOCK_RAW|libc::SOCK_CLOEXEC,libc::NETLINK_ROUTE)};assert!(raw>=0);let fd=unsafe{OwnedFd::from_raw_fd(raw)};
    let timeout=libc::timeval{tv_sec:1,tv_usec:0};assert_eq!(unsafe{libc::setsockopt(fd.as_raw_fd(),libc::SOL_SOCKET,libc::SO_RCVTIMEO,(&timeout as *const libc::timeval).cast(),std::mem::size_of_val(&timeout)as u32)},0);
    let mut address:libc::sockaddr_nl=unsafe{std::mem::zeroed()};address.nl_family=libc::AF_NETLINK as u16;
    let mut message=[0u8;44];message[..4].copy_from_slice(&44u32.to_ne_bytes());message[4..6].copy_from_slice(&20u16.to_ne_bytes());message[6..8].copy_from_slice(&0x605u16.to_ne_bytes());message[8..12].copy_from_slice(&17u32.to_ne_bytes());
    message[16]=libc::AF_INET6 as u8;message[17]=128;message[18]=2;message[19]=253;message[20..24].copy_from_slice(&index.to_ne_bytes());message[24..26].copy_from_slice(&20u16.to_ne_bytes());message[26..28].copy_from_slice(&1u16.to_ne_bytes());message[28..].copy_from_slice(&ip.octets());
    assert_eq!(unsafe{libc::sendto(fd.as_raw_fd(),message.as_ptr().cast(),message.len(),0,(&address as *const libc::sockaddr_nl).cast(),std::mem::size_of_val(&address)as u32)},44);
    let mut response=[0u8;256];let length=unsafe{libc::recv(fd.as_raw_fd(),response.as_mut_ptr().cast(),response.len(),0)};assert!(length>=20);assert_eq!(u16::from_ne_bytes(response[4..6].try_into().unwrap()),2);assert_eq!(u32::from_ne_bytes(response[8..12].try_into().unwrap()),17);assert_eq!(i32::from_ne_bytes(response[16..20].try_into().unwrap()),0);
    let bind=SocketAddr::V6(std::net::SocketAddrV6::new(ip,0,0,index));let listener=TcpListener::bind(bind).unwrap();let server=Server::on_listener(listener,None,reply(b"scoped-http"),Duration::ZERO,None);
    let stop=AtomicBool::new(false);let mut snapshot=empty("fixture",1,1_700_000_000);let(_,connections)=http::collect_paths_with_connections(&mut snapshot,&[target(server.address)],&[ip.into()],&["/".into()],&Budget::new(Duration::from_secs(2),&stop));
    assert_eq!(snapshot.facts.len(),1);assert_eq!(connections.len(),1);assert_eq!(connections[0].remote,server.address);assert!(server.finish().starts_with(b"GET / HTTP/1.1\r\n"));
    let(config,client)=fixture_tls("fe80::77",false);let listener=TcpListener::bind(bind).unwrap();let server=Server::on_listener(listener,Some(config),reply(b"scoped-tls"),Duration::ZERO,None);
    let mut transport=Transport::new(&target(server.address),&[ip.into()]).unwrap();transport.test_tls=Some(client);let fetched=transport.get("/",true,false,&Budget::new(Duration::from_secs(2),&stop)).unwrap();assert_eq!(fetched.connection.remote,server.address);assert_eq!(fetched.body.unwrap(),b"scoped-tls");server.finish();
    println!("SCOPED_HTTP_OWNED_NAMESPACE_OK");
}
