use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

pub fn identity(bytes: &[u8], edition: &str) -> Result<String, &'static str> {
    if bytes.len() > 16384 { return Err("Chrome Web Store identity is too large"); }
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "Invalid Chrome Web Store identity")?;
    let object = value.as_object().ok_or("Invalid Chrome Web Store identity")?;
    let expected = if edition == "commercial" { "enterprise" } else { edition };
    if object.len() != 5 || value["format"] != 1 || value["edition"] != expected {
        return Err("Chrome Web Store identity belongs to another edition or format");
    }
    let publisher = value["publisher_id"].as_str().ok_or("Missing Chrome Web Store publisher")?;
    if publisher.is_empty() || publisher.len() > 128 || !publisher.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err("Invalid Chrome Web Store publisher");
    }
    let id = value["item_id"].as_str().ok_or("Missing Chrome Web Store extension ID")?;
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err("Invalid Chrome Web Store extension ID");
    }
    let key = value["public_key"].as_str().ok_or("Missing Chrome Web Store public key")?;
    let der = STANDARD.decode(key).map_err(|_| "Invalid Chrome Web Store public key")?;
    // The API exporter already validates RSA SPKI. Bind the immutable caller ID to
    // those exact public bytes again before any binary gains this authority.
    if der.len() < 256 || der.len() > 2048 || STANDARD.encode(&der) != key {
        return Err("Invalid Chrome Web Store public key");
    }
    let hash = Sha256::digest(&der);
    let derived: String = hash[..16].iter().flat_map(|b| [char::from(b'a' + (b >> 4)), char::from(b'a' + (b & 15))]).collect();
    if derived != id { return Err("Chrome Web Store public key does not match its ID"); }
    Ok(id.to_owned())
}

pub fn configure(edition: &str) {
    println!("cargo:rerun-if-env-changed=MILVAGO_CHROME_WEBSTORE_IDENTITY");
    let id = match std::env::var_os("MILVAGO_CHROME_WEBSTORE_IDENTITY") {
        None => String::new(),
        Some(path) => {
            let path = std::path::PathBuf::from(path);
            assert!(!path.to_string_lossy().contains(['\r', '\n']), "Invalid Chrome Web Store identity path");
            println!("cargo:rerun-if-changed={}", path.display());
            let metadata = std::fs::symlink_metadata(&path).expect("Chrome Web Store identity file missing");
            assert!(metadata.file_type().is_file() && metadata.len() <= 16384, "Invalid Chrome Web Store identity file");
            use std::io::Read;
            let mut bytes = Vec::new();
            std::fs::File::open(&path).unwrap().take(16385).read_to_end(&mut bytes).unwrap();
            identity(&bytes, edition).expect("Invalid Chrome Web Store build identity")
        }
    };
    println!("cargo:rustc-env=MILVAGO_COMPILED_CHROME_WEBSTORE_ID={id}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> serde_json::Value {
        let key = vec![42u8; 294];
        let hash = Sha256::digest(&key);
        let id: String = hash[..16].iter().flat_map(|b| [char::from(b'a' + (b >> 4)), char::from(b'a' + (b & 15))]).collect();
        serde_json::json!({"format":1,"edition":"community","publisher_id":"synthetic-publisher","item_id":id,"public_key":STANDARD.encode(key)})
    }

    #[test]
    fn store_identity_is_bound_to_the_public_key_and_edition() {
        let value = document();
        assert_eq!(identity(&serde_json::to_vec(&value).unwrap(), "community").unwrap(), value["item_id"].as_str().unwrap());
        assert!(identity(&serde_json::to_vec(&value).unwrap(), "commercial").is_err());
        let mut other = value.clone(); other["edition"] = "enterprise".into();
        assert!(identity(&serde_json::to_vec(&other).unwrap(), "commercial").is_ok());
        for field in ["item_id", "public_key", "publisher_id"] {
            let mut bad = value.clone(); bad[field] = "../synthetic".into();
            assert!(identity(&serde_json::to_vec(&bad).unwrap(), "community").is_err());
        }
        let mut bad = value.clone(); bad["item_id"] = "a".repeat(32).into();
        assert!(identity(&serde_json::to_vec(&bad).unwrap(), "community").is_err());
        let mut bad = value; bad["unexpected"] = true.into();
        assert!(identity(&serde_json::to_vec(&bad).unwrap(), "community").is_err());
        assert!(identity(&vec![b' '; 16385], "community").is_err());
    }
}
