fn main() {
    #[cfg(windows)]
    winresource::WindowsResource::new()
        .set_icon("assets/app-icon.ico")
        .set("ProductName", "OpenPak SD Tool")
        .set("FileDescription", "OpenPak SD Tool")
        .compile()
        .expect("embed OpenPak application icon");
}
