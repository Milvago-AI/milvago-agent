//! Fixed-destination discovery GETs. IP routing data never travels through a URL.
use crate::{Budget,http::{Connection,Target,admitted}};
use http_body_util::{BodyExt,Empty};
use hyper::{Request,body::Bytes,header};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig,RootCertStore,pki_types::ServerName};
use std::{future::Future,net::{IpAddr,SocketAddr},sync::Arc,task::Poll,time::{Duration,Instant}};
use tokio::{io::{AsyncRead,AsyncWrite},net::TcpStream,runtime::Runtime,task::JoinHandle};

const BODY_LIMIT:usize=65536;
type Result<T>=std::result::Result<T,&'static str>;
trait Io:AsyncRead+AsyncWrite+Unpin+Send{}
impl<T:AsyncRead+AsyncWrite+Unpin+Send> Io for T{}

pub(super) struct Fetched{
    pub status:u16,
    pub content_type:Option<String>,
    // None preserves an observed response head when its body must be refused.
    pub body:Option<Vec<u8>>,
    pub connection:Connection,
}
pub(super) struct Transport{
    address:SocketAddr,
    runtime:Runtime,
    #[cfg(test)]
    test_tls:Option<Arc<ClientConfig>>,
}
type Driver=Option<JoinHandle<std::result::Result<(),hyper::Error>>>;
async fn close_driver(driver:&mut Driver){if let Some(task)=driver.take(){task.abort();let _=task.await;}}

fn tls_config(roots:RootCertStore)->Result<Arc<ClientConfig>>{
    let mut config=ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().map_err(|_|"tls_unavailable")?
        .with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols=vec![b"http/1.1".to_vec()];Ok(Arc::new(config))
}
fn system_tls()->Result<Arc<ClientConfig>>{
    // Service discovery trusts installed system/public roots, not paths chosen
    // through the invoking process's environment. Never mutate that environment.
    if std::env::var_os("SSL_CERT_FILE").is_some()||std::env::var_os("SSL_CERT_DIR").is_some(){return Err("ambient_tls_roots_refused");}
    let mut roots=RootCertStore::empty();roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in rustls_native_certs::load_native_certs().certs{let _=roots.add(cert);}
    tls_config(roots)
}
fn authority(address:SocketAddr)->String{
    match address.ip(){IpAddr::V4(ip)=>format!("{ip}:{}",address.port()),IpAddr::V6(ip)=>format!("[{ip}]:{}",address.port())}
}
impl Transport{
    pub fn new(target:&Target,allowed:&[IpAddr])->Result<Self>{
        if !admitted(target.address,allowed){return Err("destination_refused");}
        if let SocketAddr::V6(value)=target.address{
            if value.ip().is_unicast_link_local()&&value.scope_id()==0{return Err("missing_ipv6_scope");}
        }
        // A synchronous collector must not nest and later drop a runtime inside
        // another runtime. Return a visibility gap instead of panicking.
        if tokio::runtime::Handle::try_current().is_ok(){return Err("runtime_context_refused");}
        let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_|"transport_unavailable")?;
        Ok(Self{address:target.address,runtime,#[cfg(test)]test_tls:None})
    }
    pub fn get(&self,path:&str,https:bool,discard_bad_request:bool,budget:&Budget<'_>)->Result<Fetched>{
        if !milvago_discovery_engine::valid_http_path(path){return Err("path_refused");}
        let captured=Instant::now();let timeout=budget.remaining()?;
        let deadline=captured.checked_add(timeout).ok_or("timeout")?;
        let tls=if https{
            #[cfg(test)]let selected=self.test_tls.clone();
            #[cfg(not(test))]let selected:Option<Arc<ClientConfig>>=None;
            Some(match selected{Some(value)=>value,None=>system_tls()?})
        }else{None};
        budget.check()?;
        let mut driver=None;let mut fetched=None;
        let outcome=self.runtime.block_on(async{
            let outcome={
                let mut operation=Box::pin(self.fetch(path,tls,discard_bad_request,&mut driver,&mut fetched));
                let mut pulse=Box::pin(tokio::time::sleep(Duration::ZERO));
                std::future::poll_fn(|cx|{
                    if let Err(error)=budget.check(){return Poll::Ready(Err(error));}
                    if Instant::now()>=deadline{return Poll::Ready(Err("timeout"));}
                    if let Poll::Ready(result)=operation.as_mut().poll(cx){
                        return Poll::Ready(budget.check().and_then(|_|if Instant::now()<deadline{result}else{Err("timeout")}));
                    }
                    if pulse.as_mut().poll(cx).is_ready(){
                        let next=(Instant::now()+Duration::from_millis(10)).min(deadline);
                        pulse.as_mut().reset(tokio::time::Instant::from_std(next));let _=pulse.as_mut().poll(cx);
                    }
                    Poll::Pending
                }).await
            };
            // Custody outlives fetch, including error, timeout and cancellation.
            // Cleanup gets no new admission/IO window and is awaited once.
            close_driver(&mut driver).await;outcome
        });
        budget.check()?;
        if outcome.is_err(){if let Some(head)=fetched.as_mut(){head.body=None;}}
        match fetched{Some(head)=>Ok(head),None=>Err(outcome.err().unwrap_or("response_unavailable"))}
    }

    async fn fetch(&self,path:&str,tls:Option<Arc<ClientConfig>>,discard_bad_request:bool,driver:&mut Driver,fetched:&mut Option<Fetched>)->Result<()>{
        // This is the admitted SocketAddr itself, including its IPv6 scope ID.
        // No resolver, proxy, URL authority or response field can replace it.
        let stream=TcpStream::connect(self.address).await.map_err(|_|"connect_failed")?;
        let connection=Connection{remote:stream.peer_addr().map_err(|_|"peer_unavailable")?,local:stream.local_addr().map_err(|_|"peer_unavailable")?};
        if connection.remote!=self.address{return Err("different_peer");}
        let io:Box<dyn Io>=match tls{
            Some(config)=>{
                // An IP name verifies the certificate's IP SAN and sends no
                // artificial DNS name/SNI. The interface zone is routing data.
                let name=ServerName::IpAddress(self.address.ip().into());
                let stream=tokio_rustls::TlsConnector::from(config).connect(name,stream).await.map_err(|_|"tls_refused")?;Box::new(stream)
            },
            None=>Box::new(stream),
        };
        let (mut sender,connection_task)=hyper::client::conn::http1::Builder::new().max_buf_size(65536)
            .handshake::<_,Empty<Bytes>>(TokioIo::new(io)).await.map_err(|_|"http_unavailable")?;
        *driver=Some(tokio::spawn(connection_task));
        let request=Request::builder().method("GET").uri(path).header(header::HOST,authority(self.address))
            .header(header::ACCEPT,"text/html, application/json, application/manifest+json")
            .header(header::USER_AGENT,"Milvago-Discovery/1").header(header::CONNECTION,"close")
            .body(Empty::<Bytes>::new()).map_err(|_|"request_refused")?;
        let response=sender.send_request(request).await.map_err(|_|"response_failed")?;
        let status=response.status().as_u16();
        let content_type=response.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok())
            .filter(|v|v.len()<=256).and_then(|v|v.split(';').next()).map(|v|v.trim().to_ascii_lowercase());
        let length=response.headers().get(header::CONTENT_LENGTH).and_then(|v|v.to_str().ok()).and_then(|v|v.parse::<u64>().ok());
        *fetched=Some(Fetched{status,content_type,body:None,connection});
        if (300..400).contains(&status)||discard_bad_request&&status==400||length.is_some_and(|n|n>BODY_LIMIT as u64){return Ok(());}
        let mut body=response.into_body();let mut bytes=Vec::new();let mut complete=true;
        while let Some(frame)=body.frame().await{
            let Ok(frame)=frame else{complete=false;break;};
            if let Some(data)=frame.data_ref(){if data.len()>BODY_LIMIT-bytes.len(){complete=false;break;}bytes.extend_from_slice(data);}
        }
        if complete{fetched.as_mut().ok_or("response_unavailable")?.body=Some(bytes);}Ok(())
    }
}

#[cfg(test)]
#[path="http_transport_tests.rs"]
mod tests;
