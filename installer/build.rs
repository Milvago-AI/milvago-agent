#[path = "../chrome-webstore-build.rs"]
mod chrome_webstore;

fn main() {
    let edition = if std::env::var_os("CARGO_FEATURE_COMMERCIAL").is_some() { "commercial" } else { "community" };
    chrome_webstore::configure(edition);
}
