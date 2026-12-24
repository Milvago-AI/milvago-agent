//! Internal, separately signed App Sandbox worker. Never an authority endpoint.
fn main(){
    #[cfg(all(target_os="macos",feature="portable-proxy"))]
    {if std::env::args_os().count()!=1||milvago_browser_agent::proxy::macos::worker_main().is_err(){std::process::exit(1);}return;}
    #[cfg(not(all(target_os="macos",feature="portable-proxy")))]
    std::process::exit(1);
}
