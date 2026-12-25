use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=VEIL_COMMIT");
    println!("cargo:rerun-if-env-changed=VEIL_BUILD_DATE");
    println!("cargo:rerun-if-changed=../.git/HEAD");
    let commit = std::env::var("VEIL_COMMIT").ok().filter(|c| !c.is_empty()).or_else(|| {
        let out = Command::new("git").args(["rev-parse", "--short=9", "HEAD"]).output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    });
    let date = std::env::var("VEIL_BUILD_DATE").ok().filter(|d| !d.is_empty());
    let mut line = env!("CARGO_PKG_VERSION").to_string();
    let parts: Vec<String> = commit.into_iter().chain(date).collect();
    if !parts.is_empty() {
        line = format!("{line} ({})", parts.join(", "));
    }
    println!("cargo:rustc-env=VEIL_VERSION_LINE={line}");
}
