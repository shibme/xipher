fn main() {
    for key in [
        "XIPHER_VERSION",
        "XIPHER_COMMIT_DATE",
        "XIPHER_FULL_COMMIT",
        "XIPHER_RELEASE_URL",
    ] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    if let Ok(out) = std::process::Command::new(rustc).arg("--version").output() {
        let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !version.is_empty() {
            println!("cargo:rustc-env=XIPHER_RUST_VERSION={version}");
        }
    }
    println!("cargo:rerun-if-changed=build.rs");
}
