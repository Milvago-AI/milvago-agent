fn main() {
    println!("cargo:rerun-if-changed=native/browser.h");
    println!("cargo:rerun-if-changed=native/browser.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let mut build = cc::Build::new();
        build.file("native/browser.m").flag("-fobjc-arc")
            .flag("-fobjc-arc-exceptions").flag("-fblocks").flag("-std=gnu11")
            .warnings(true);
        // The same source serves the Agent and its sandboxed extension client.
        // Extension builds must reject APIs the SDK excludes from extensions.
        if std::env::var_os("CARGO_FEATURE_APP_EXTENSION").is_some() {
            build.flag("-fapplication-extension");
        }
        build.compile("milvago_browser_ipc");
        println!("cargo:rustc-link-lib=framework=Foundation");
    }
}
