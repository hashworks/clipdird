use std::env;
use std::io::Read;
use std::fs;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let cargo_toml = fs::read_to_string(manifest.join("Cargo.toml")).unwrap();
    let meta: toml::Value = toml::from_str(&cargo_toml).unwrap();
    let gl = &meta["package"]["metadata"]["gitleaks"];
    let version = gl["version"].as_str().unwrap().to_string();
    let pin = gl["sha256"].as_str().unwrap().to_string();

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let dest = out_dir.join("gitleaks.toml");
    let mut source = String::new();

    if let Ok(override_path) = env::var("CLIPDIRD_GITLEAKS_TOML") {
        fs::copy(&override_path, &dest).unwrap_or_else(|e| panic!("copying {override_path}: {e}"));
        source = format!("custom override {override_path}");
    } else {
        let cached_matches = fs::read(&dest)
            .map(|data| format!("{:x}", Sha256::digest(&data)) == pin)
            .unwrap_or(false);
        if !cached_matches {
            let url = format!(
                "https://raw.githubusercontent.com/gitleaks/gitleaks/v{version}/config/gitleaks.toml"
            );
            match ureq::get(&url).call() {
                Ok(resp) => {
                    let mut body = Vec::new();
                    resp.into_reader()
                        .read_to_end(&mut body)
                        .unwrap_or_else(|e| panic!("reading {url}: {e}"));
                    let hash = format!("{:x}", Sha256::digest(&body));
                    assert_eq!(
                        hash, pin,
                        "gitleaks.toml at v{version} does not match the pinned sha256"
                    );
                    fs::write(&dest, &body).unwrap();
                    source = format!("downloaded v{version} (sha256 verified)");
                }
                Err(_) => {
                    let vendored = manifest
                        .join("rules")
                        .join(format!("gitleaks-v{version}.toml"));
                    let vendored_hash = fs::read(&vendored)
                        .map(|data| format!("{:x}", Sha256::digest(&data)))
                        .unwrap_or_default();
                    assert_eq!(
                        vendored_hash, pin,
                        "download failed and vendored rules file is missing or does not match the pin"
                    );
                    fs::copy(&vendored, &dest).unwrap();
                    println!(
                        "cargo:warning=gitleaks rules download failed; using vendored v{version} rules"
                    );
                    source = format!("vendored v{version}");
                }
            }
        }
    }

    fs::write(out_dir.join("gitleaks.version"), &version).unwrap();
    println!("cargo:rustc-env=CLIPDIRD_GITLEAKS_VERSION={version}");
    println!("cargo:rerun-if-env-changed=CLIPDIRD_GITLEAKS_TOML");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!(
        "cargo:rerun-if-changed={}",
        manifest.join("rules").display()
    );
    let _ = source;
}
