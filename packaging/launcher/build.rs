use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=LUMI_WINDOWS_ICON");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    // Both packagers supply NSH's multi-resolution icon. Standalone cargo
    // tests don't have a staged NSH application.
    let Some(icon) = env::var_os("LUMI_WINDOWS_ICON") else {
        return;
    };
    let icon = icon.to_str().expect("Invalid NSH icon path");
    println!("cargo:rerun-if-changed={icon}");
    winresource::WindowsResource::new()
        .set("ProductName", "Lumi")
        .set("FileDescription", "Lumi")
        .set_icon(icon)
        .compile_for("lumi-launcher")
        .expect("Failed to embed NSH icon in Lumi.exe");
}
