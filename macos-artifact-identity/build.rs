fn main() {
    for path in ["native/identity.h", "native/layout.c", "native/macho.c", "native/signature.c", "native/correspondence.c", "native/identity.c", "native/review.c", "native/provider.c", "native/safari.c", "native/safari_macho.c", "native/application.c"] {
        println!("cargo:rerun-if-changed={path}");
    }
    println!("cargo:rerun-if-changed=native/application_expected.c");
    let mut build = cc::Build::new();
    build.files(["native/layout.c","native/macho.c","native/signature.c","native/correspondence.c","native/review.c", "native/provider.c", "native/safari.c", "native/safari_macho.c", "native/application.c"]).flag("-std=c11").warnings(true)
        // These files put several statements on one line on purpose.
        .flag_if_supported("-Wno-misleading-indentation");
    build.file("native/application_expected.c");
    println!("cargo:rerun-if-changed=native/release_location.c");
    build.file("native/release_location.c");
    println!("cargo:rerun-if-changed=native/application_agent.c");
    build.file("native/application_agent.c");
    println!("cargo:rerun-if-changed=native/application_retirement.c");
    build.file("native/application_retirement.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        build.file("native/identity.c");
        println!("cargo:rerun-if-changed=native/service_management.m");
        cc::Build::new().file("native/service_management.m").flag("-fobjc-arc")
            .flag("-fobjc-arc-exceptions").flag("-fobjc-exceptions").flag("-fblocks").warnings(true)
            .compile("milvago_service_management");
        for framework in ["CoreFoundation", "Security", "Foundation", "ServiceManagement"] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }
    build.compile("milvago_artifact_identity");
}
