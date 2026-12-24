#[cfg(target_os="macos")]
fn main(){
    if milvago_browser_agent::proxy::run_network_extension().is_err(){std::process::exit(1);}
}
#[cfg(not(target_os="macos"))]
fn main(){std::process::exit(1);}
