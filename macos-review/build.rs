#[path="../packaging/macos/agent-info.rs"]
mod native_info;
fn main(){
    println!("cargo:rerun-if-changed=../packaging/macos/agent-info.rs");
    let edition=if std::env::var_os("CARGO_FEATURE_COMMERCIAL").is_some(){"commercial"}else{"community"};
    native_info::emit_review_if_requested(edition).expect("macOS Review metadata refused");
    println!("cargo:rerun-if-changed=native/review-ui.m");
    println!("cargo:rerun-if-changed=native/review-ui.h");
    println!("cargo:rerun-if-changed=native/review-launcher.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref()==Ok("macos"){
        cc::Build::new().file("native/review-ui.m").file("native/review-launcher.m").flag("-fobjc-arc")
            .flag("-fobjc-arc-exceptions").flag("-fblocks").flag("-std=gnu11").warnings(true).compile("milvago_review_ui");
        println!("cargo:rustc-link-lib=framework=AppKit");
    }
}
