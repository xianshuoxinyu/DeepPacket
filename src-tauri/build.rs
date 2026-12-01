fn main() {
    #[cfg(windows)]
    {
        // 仓库自带 Npcap SDK；显式加入 x64 链接目录，避免换机器后找不到 wpcap.lib
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let npcap_lib = std::path::Path::new(&manifest_dir)
            .join("npcap-sdk")
            .join("Lib")
            .join("x64");
        if npcap_lib.exists() {
            println!("cargo:rustc-link-search=native={}", npcap_lib.display());
        }
    }
    tauri_build::build()
}
