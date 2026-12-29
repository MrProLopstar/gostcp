fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/gostcp.ico");
    println!("cargo:rerun-if-changed=assets/gostcp.manifest");
    #[cfg(windows)]
    {
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
            return;
        }
        let version = env!("CARGO_PKG_VERSION");
        let file_version = if version.matches('.').count() == 2 {
            format!("{version}.0")
        } else {
            version.to_string()
        };
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/gostcp.ico");
        res.set_manifest_file("assets/gostcp.manifest");
        res.set("ProductName", "gostcp");
        res.set("FileDescription", "gostcp - GOST cryptography toolkit");
        res.set("CompanyName", "gostcp contributors");
        res.set("LegalCopyright", "MIT License");
        res.set("ProductVersion", version);
        res.set("FileVersion", &file_version);
        res.compile().expect("failed to compile Windows resources");
    }
}
