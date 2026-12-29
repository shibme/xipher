//! On macOS, a library knows its own address, and every program that is linked with it looks for it there. Unless it
//! is set, that is the folder where the library was built.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("apple") {
        println!("cargo::rustc-cdylib-link-arg=-Wl,-install_name,@rpath/xipher.dylib");
    }
}
