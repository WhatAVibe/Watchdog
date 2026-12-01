fn main() {
    println!("cargo:rerun-if-changed=assets/watchdog.ico");
    let mut res = winres::WindowsResource::new();
    res.set_icon("assets/watchdog.ico");
    if let Err(e) = res.compile() {
        println!("cargo:warning=could not embed exe icon: {e}");
    }
}
