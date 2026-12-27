fn main() {
    println!("cargo:rerun-if-changed=../../assets/upn-logo.ico");
    #[cfg(windows)]
    {
        let icon_path = std::path::Path::new("../../assets/upn-logo.ico");
        if icon_path.exists() {
            let mut res = winres::WindowsResource::new();
            res.set_icon("../../assets/upn-logo.ico");
            if let Err(err) = res.compile() {
                println!("cargo:warning=Failed to embed Windows icon: {}", err);
            }
        }
    }
}
