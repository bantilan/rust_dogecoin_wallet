//! Build script: probe for a system/install.sh-built libdogecoin (+ liboqs).
//! Stage 1 must build with OR without the native libs present, so this script
//! only emits `cargo:rustc-link-lib` when the static/shared lib is actually
//! found. FFI symbols are declared but not called by Stage-1 code paths, so
//! an absent lib does not break the link. Later stages gate real FFI calls on
//! the `libdogecoin_linked` cfg emitted here.

use std::env;
use std::path::PathBuf;

fn lib_exists(dir: &str, names: &[&str]) -> bool {
    names.iter().any(|n| {
        PathBuf::from(dir).join(n).exists() || PathBuf::from(dir).join("lib").join(n).exists()
    })
}

fn main() {
    println!("cargo:rerun-if-env-changed=LIBDOGECOIN_DIR");
    println!("cargo:rerun-if-env-changed=LIBDOGECOIN_NO_LINK");
    println!("cargo:rerun-if-changed=build.rs");
    // Declare the custom cfg in both linked and stub builds so `cfg()` /
    // `cfg!` uses never trip `unexpected_cfgs` (Stage 2 crypto gates the
    // Raccoon backend on it).
    println!("cargo:rustc-check-cfg=cfg(libdogecoin_linked)");

    // Explicit opt-out for pure-Rust builds / CI without native deps.
    if env::var("LIBDOGECOIN_NO_LINK").is_ok() {
        println!("cargo:warning=LIBDOGECOIN_NO_LINK set: building without native libdogecoin (FFI calls unavailable)");
        return;
    }

    // Candidate roots: env override first, then install.sh default prefix,
    // then system library paths.
    let mut roots: Vec<String> = Vec::new();
    if let Ok(d) = env::var("LIBDOGECOIN_DIR") {
        roots.push(d);
    }
    if let Ok(home) = env::var("HOME") {
        roots.push(format!("{home}/.local/dogecoin-pq-wallet"));
        roots.push(format!("{home}/Projects/DogecoinRustWallet/.deps"));
    }
    roots.push("/usr/local".to_string());
    roots.push("/usr".to_string());

    let lib_names = ["libdogecoin.a", "libdogecoin.so", "libdogecoin.dylib"];
    let mut linked = false;
    for root in &roots {
        for sub in ["lib", "lib64", "."] {
            let dir = if sub == "." {
                root.clone()
            } else {
                format!("{root}/{sub}")
            };
            if lib_exists(&dir, &lib_names) {
                println!("cargo:rustc-link-search=native={dir}");
                println!("cargo:rustc-link-lib=dogecoin");
                // liboqs + gmp/mpfr only needed when libdogecoin was built
                // with PQC support; link each only if present.
                for (lib, files) in [
                    ("oqs", ["liboqs.a", "liboqs.so", "liboqs.dylib"]),
                    ("gmp", ["libgmp.a", "libgmp.so", "libgmp.dylib"]),
                    ("mpfr", ["libmpfr.a", "libmpfr.so", "libmpfr.dylib"]),
                ] {
                    if lib_exists(&dir, &files) {
                        println!("cargo:rustc-link-lib={lib}");
                    }
                }
                println!("cargo:warning=linking native libdogecoin from {dir}");
                linked = true;
                break;
            }
        }
        if linked {
            break;
        }
    }

    if linked {
        println!("cargo:rustc-cfg=libdogecoin_linked");
    } else {
        println!("cargo:warning=native libdogecoin not found (run ./install.sh); building with FFI stubs only");
    }
}
