use std::{env,fs::OpenOptions,io::Write,path::PathBuf,time::{SystemTime,UNIX_EPOCH}};

fn compiled_pins() -> Result<(),String> {
    let bytes=match env::var("MILVAGO_SAFARI_ROLE_PINS_JSON") {
        Ok(value)=>value.into_bytes(),Err(env::VarError::NotPresent)=>Vec::new(),
        Err(_)=>return Err("Safari pin input must be UTF-8".into()),
    };
    if bytes.len()>16*1024 || bytes.contains(&0){return Err("Safari pin input exceeds bounds".into());}
    let directory=PathBuf::from(env::var_os("OUT_DIR").ok_or("missing build output")?);
    let text=directory.to_str().ok_or("invalid build output")?;
    if !directory.is_absolute()||text.len()>3500||text.bytes().any(|b|matches!(b,0|b'\r'|b'\n')){return Err("invalid build output".into());}
    let stamp=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"invalid build clock")?.as_nanos();
    for attempt in 0..32 {
        let path=directory.join(format!("milvago-safari-pins-{}-{stamp}-{attempt}.bin",std::process::id()));
        let mut options=OpenOptions::new();options.write(true).create_new(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;options.mode(0o600);}
        match options.open(&path) {
            Ok(mut file)=>{
                file.write_all(&bytes).map_err(|_|"cannot write Safari pin input")?;
                file.sync_all().map_err(|_|"cannot sync Safari pin input")?;
                println!("cargo:rustc-env=MILVAGO_COMPILED_SAFARI_PINS_PATH={}",path.to_str().ok_or("invalid build output")?);
                return Ok(());
            },
            Err(error)if error.kind()==std::io::ErrorKind::AlreadyExists=>continue,
            Err(_)=>return Err("cannot create Safari pin input".into()),
        }
    }
    Err("cannot allocate Safari pin input".into())
}

fn main() {
    compiled_pins().expect("Safari build inputs refused");
    println!("cargo:rerun-if-env-changed=MILVAGO_SAFARI_ROLE_PINS_JSON");
    for file in ["native/safari.h", "native/application.h", "native/application.c", "native/installed.c", "native/authority.m", "native/handler.m"] {
        println!("cargo:rerun-if-changed={file}");
    }
    if std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref()==Ok("unix") {
        cc::Build::new().file("native/installed.c").file("native/application.c").flag("-std=c11").warnings(true).compile("milvago_safari_installed");
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new().files(["native/authority.m", "native/handler.m"])
            .flag("-fobjc-arc").flag("-fobjc-arc-exceptions")
            .flag("-fblocks").flag("-fapplication-extension").flag("-std=gnu11")
            .warnings(true).compile("milvago_safari_native");
        for framework in ["Foundation", "SafariServices", "Security"] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
        println!("cargo:rustc-link-lib=proc");
    }
}
