fn main(){
    println!("cargo:rerun-if-changed=native/auth.m");
    println!("cargo:rerun-if-changed=native/auth.h");
    println!("cargo:rerun-if-changed=native/server.m");
    println!("cargo:rerun-if-changed=native/provider.m");
    println!("cargo:rerun-if-changed=native/provider-drain.h");
    println!("cargo:rerun-if-changed=native/process_snapshot.c");
    println!("cargo:rerun-if-changed=native/discovery.c");
    println!("cargo:rerun-if-changed=native/discovery.h");
    println!("cargo:rerun-if-changed=native/registry.m");
    println!("cargo:rerun-if-changed=native/registry-state.h");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref()==Ok("macos"){
        let mut native=cc::Build::new();
        native.file("native/auth.m").file("native/server.m").file("native/registry.m").flag("-fobjc-arc")
            .flag("-fobjc-arc-exceptions").flag("-fblocks").flag("-std=gnu11").warnings(true);
        if std::env::var_os("CARGO_FEATURE_NATIVE_TESTS").is_some(){native.define("MILVAGO_NATIVE_TESTS",None);}
        if std::env::var_os("CARGO_FEATURE_NETWORK_PROVIDER").is_some(){
            native.file("native/provider.m");
            println!("cargo:rustc-link-lib=framework=NetworkExtension");
            println!("cargo:rustc-link-lib=framework=Network");
        }
        native.compile("milvago_flow_auth");
        cc::Build::new().file("native/process_snapshot.c").file("native/discovery.c").flag("-std=c11").warnings(true)
            .compile("milvago_process_snapshot");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=SystemExtensions");
        println!("cargo:rustc-link-lib=bsm");
        println!("cargo:rustc-link-lib=proc");
    }
}
