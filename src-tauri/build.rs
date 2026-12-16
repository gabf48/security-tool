use std::path::Path;

fn main() {
    // Inject the Gmail OAuth client secret at build time from a local,
    // git-ignored file so it never lands in version control.
    // On machines without the file the Gmail flow reports a clear error.
    let secret_path = Path::new("gmail_secret.txt");
    if let Ok(secret) = std::fs::read_to_string(secret_path) {
        let secret = secret.trim().to_string();
        if !secret.is_empty() {
            println!("cargo:rustc-env=GOOGLE_CLIENT_SECRET={}", secret);
        }
    }
    println!("cargo:rerun-if-changed=gmail_secret.txt");

    tauri_build::build()
}