fn main() {
    // Point the linker to the Npcap SDK lib directory
    // Uses the LIB_NPCAP_SDK env var if set, otherwise looks relative to project
    let sdk_path = std::env::var("LIB_NPCAP_SDK").unwrap_or_else(|_| {
        let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        // Look for SDK in parent directory
        format!("{}\\..\\npcap-sdk\\Lib\\x64", manifest)
    });

    println!("cargo:rustc-link-search=native={}", sdk_path);
}
