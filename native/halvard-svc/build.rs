fn main() {
    println!("cargo:rerun-if-changed=../installer/art/halvard.ico");
    #[cfg(windows)]
    embed_icon();
}

#[cfg(windows)]
fn embed_icon() {
    let ico = std::path::Path::new("../installer/art/halvard.ico");
    if !ico.exists() {
        println!("cargo:warning=halvard.ico was not found; the tray will load the installed icon file");
        return;
    }
    let mut res = winres::WindowsResource::new();
    res.set_icon(ico.to_str().unwrap_or("../installer/art/halvard.ico"));
    if let Err(e) = res.compile() {
        println!("cargo:warning=could not embed halvard.ico: {e}");
    }
}
