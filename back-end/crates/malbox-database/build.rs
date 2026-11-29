//! Rebuilds the crate when `migrations/` changes, since `sqlx::migrate!`
//! embeds that directory at compile time.

fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
