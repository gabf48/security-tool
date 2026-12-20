use std::path::Path;

fn main() {
    // Inject the Gmail OAuth client secret at build time so it never lands
    // in version control. Source priority:
    // 1. local, git-ignored gmail_secret.txt (developer machines)
    // 2. GOOGLE_CLIENT_SECRET env var (GitHub Actions repo secret)
    // Without either, the Gmail flow reports a clear error.
    let secret_path = Path::new("gmail_secret.txt");
    let secret = std::fs::read_to_string(secret_path)
        .ok()
        .or_else(|| std::env::var("GOOGLE_CLIENT_SECRET").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(secret) = secret {
        println!("cargo:rustc-env=GOOGLE_CLIENT_SECRET={}", secret);
    }
    println!("cargo:rerun-if-changed=gmail_secret.txt");

    tauri_build::build()
}