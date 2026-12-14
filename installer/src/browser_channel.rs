//! Release-selected Chrome distribution. The environment is read only at build time.
use std::{io::Read, path::Path};

pub const STORE_ID: &str = env!("MILVAGO_COMPILED_CHROME_WEBSTORE_ID");
pub const STORE_UPDATE_URL: &str = "https://clients2.google.com/service/update2/crx";
pub const STORE_FILE: &str = "extension-chrome-webstore-id.txt";

pub fn for_vendor<'a>(vendor: &str, local: &'a str) -> &'a str {
    select(vendor, local, STORE_ID)
}

fn select<'a>(vendor: &str, local: &'a str, store: &'a str) -> &'a str {
    if vendor == "Google\\Chrome" && !store.is_empty() { store } else { local }
}

pub fn origins(local: &str) -> Vec<String> {
    let mut ids = vec![local];
    if !STORE_ID.is_empty() && STORE_ID != local { ids.push(STORE_ID); }
    ids.into_iter().map(|id| format!("chrome-extension://{id}/")).collect()
}

pub fn installed_id(root: &Path) -> Result<String, &'static str> {
    let path = root.join(STORE_FILE);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(_) => return Err("Chrome Web Store identity file unreadable"),
    };
    if !metadata.file_type().is_file() || metadata.len() > 64 { return Err("Invalid installed Chrome Web Store identity"); }
    let mut value = String::new();
    std::fs::File::open(path).map_err(|_| "Chrome Web Store identity file unreadable")?.take(65).read_to_string(&mut value).map_err(|_| "Invalid installed Chrome Web Store identity")?;
    let id = value.trim();
    if value.len() > 64 || (!id.is_empty() && (id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)))) {
        return Err("Invalid installed Chrome Web Store identity");
    }
    Ok(id.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_store_channel_changes_only_google_chrome() {
        let (local, store) = ("a".repeat(32), "b".repeat(32));
        assert_eq!(select("Google\\Chrome", &local, &store), store);
        for vendor in ["Microsoft\\Edge", "BraveSoftware\\Brave", "Chromium", "Vivaldi", "TheBrowserCompany\\Arc"] {
            assert_eq!(select(vendor, &local, &store), local);
        }
        assert_eq!(select("Google\\Chrome", &local, ""), local);
        assert!(!origins(&local).iter().any(|s| s.contains('*')));
    }

    #[test]
    fn installed_store_ids_are_bounded_and_cannot_select_a_path_or_origin() {
        let root = std::env::temp_dir().join(format!("milvago-channel-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join(STORE_FILE);
        assert_eq!(installed_id(&root).unwrap(), "");
        for value in ["", "\n", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n"] {
            std::fs::write(&path, value).unwrap();
            assert_eq!(installed_id(&root).unwrap(), value.trim());
        }
        for value in ["../outside", "https://example.invalid", "Ａ" , &"a".repeat(65)] {
            std::fs::write(&path, value).unwrap();
            assert!(installed_id(&root).is_err());
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(installed_id(&root).is_err());
        std::fs::remove_dir(&path).unwrap();
        std::fs::remove_dir(&root).unwrap();
    }
}
