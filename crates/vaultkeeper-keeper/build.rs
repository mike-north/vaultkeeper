//! Builds the Darwin process metadata adapter against the platform SDK.

fn main() {
    // This build script runs on the host. A macOS host may also build the
    // workspace for WASM, which has no daemon or Darwin process APIs.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let source = "src/daemon/darwin_process.c";
        println!("cargo:rerun-if-changed={source}");
        println!("cargo:rustc-link-lib=bsm");
        cc::Build::new()
            .file(source)
            .compile("vaultkeeper_darwin_process");
    }
}
