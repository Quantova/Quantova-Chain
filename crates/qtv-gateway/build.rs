use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-env-changed=QTV_GIT_COMMIT");
    println!("cargo:rerun-if-env-changed=QTV_GIT_TAG");
    let commit = resolve("QTV_GIT_COMMIT", &["rev-parse", "HEAD"]);
    let tag = resolve(
        "QTV_GIT_TAG",
        &["describe", "--tags", "--always", "--dirty"],
    );
    println!("cargo:rustc-env=QTV_GIT_COMMIT={commit}");
    println!("cargo:rustc-env=QTV_GIT_TAG={tag}");
}

fn resolve(var: &str, args: &[&str]) -> String {
    if let Ok(value) = std::env::var(var) {
        let trimmed = value.trim().to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}
